#include "syscall_policy.h"

#include "../engine/alloc_space.h"
#include "../engine/diag_trace.h"

#include <unicorn/unicorn.h>

#include <array>
#include <vector>

namespace sheller::syscalls {
namespace {

// Real NT ABI: arguments 5+ travel on the guest stack, the first of them at
// RSP + 0x28 (0x20 shadow space + 0x8 return address).
constexpr std::uint64_t kStackArgsOffset = 0x28;
constexpr std::size_t kStackArgCount = kFrameStackArgCount;

constexpr std::uint64_t kAllocationPageMask = 0xFFF;

// NtQuery* output shapes vary, but the verdict fields the dispatch and its
// anti-debug checks read all mean "none / zero / no" when zeroed. Zeroing a
// bounded prefix of the information buffer plus the return-length out-param
// answers every query in that family with the honest no-debugger
// environment, without per-info-class tables.
constexpr std::size_t kQueryZeroBytes = 0x40;

bool read_guest_memory(uc_engine* uc, const std::uint64_t va, void* const dst,
                       const std::size_t size)
{
    return uc_mem_read(uc, va, dst, size) == UC_ERR_OK;
}

// True when every byte of [va, va + size) sits in a region whose permissions
// include read. guest_span_mapped proves the address space covers the span
// (adjacent mappings merged, no holes, no wrap); this adds the permission half,
// which uc_mem_read does not enforce (it succeeds on a UC_PROT_NONE page). A
// span the guest could not legally read is refused BEFORE the host allocates a
// buffer for it - the allocation must never be the step that discovers a bad
// span. Adjacent readable regions are accepted, matching the merge
// guest_span_mapped performs.
bool guest_span_readable(uc_engine* uc, const std::uint64_t va, const std::uint64_t size)
{
    if (uc == nullptr || size == 0 || va + size < va) {
        return false;
    }
    uc_mem_region* regions = nullptr;
    std::uint32_t count = 0;
    if (uc_mem_regions(uc, &regions, &count) != UC_ERR_OK) {
        return false;
    }
    // Walk the span left to right: the current region must start at or before
    // the cursor, be readable, and extend past it; the cursor then jumps to the
    // region's end. A gap, an empty region, or a non-readable region refuses.
    std::uint64_t cursor = va;
    const std::uint64_t end = va + size;
    bool covered = false;
    while (cursor < end) {
        bool advanced = false;
        for (std::uint32_t i = 0; i < count; ++i) {
            const std::uint64_t begin = regions[i].begin;
            const std::uint64_t region_end = regions[i].end + 1; // inclusive in unicorn
            if (begin > cursor || region_end <= cursor) {
                continue;
            }
            if ((regions[i].perms & UC_PROT_READ) == 0) {
                uc_free(regions);
                return false;
            }
            cursor = (std::min)(region_end, end);
            advanced = true;
            break;
        }
        if (!advanced) {
            uc_free(regions);
            return false;
        }
        covered = true;
    }
    uc_free(regions);
    return covered;
}

// Arguments 5..9: the frame's out-of-band window when the ABI marshalled them
// (x86 int-2E), the guest stack at RSP+0x28 otherwise (x64 syscall).
bool read_stack_arguments(uc_engine* uc, const SyscallFrame& frame,
                          std::array<std::uint64_t, kStackArgCount>& out)
{
    if (frame.stack_args != nullptr) {
        out = *frame.stack_args;
        return true;
    }
    return read_guest_memory(uc, frame.rsp + kStackArgsOffset, out.data(), sizeof out);
}

// Guest pointer width from the live engine mode: PE32 replays (the WOW64
// capture route) answer 4-byte handles, x64 replays 8-byte ones. A null
// engine (policy-layer probes without a guest) reads as x64.
std::size_t guest_pointer_bytes(uc_engine* const uc)
{
    uc_mode mode = UC_MODE_64;
    if (uc != nullptr && uc_ctl_get_mode(uc, &mode) == UC_ERR_OK && (mode & UC_MODE_32) != 0) {
        return 4;
    }
    return 8;
}

// The client addressable limit for a guest pointer width: a span whose last
// byte passes this limit does not exist in the guest address space.
constexpr std::uint64_t address_limit_for(const std::size_t width)
{
    return width == 4 ? 0xFFFFFFFFull : ~std::uint64_t{0};
}

} // namespace

bool read_stack_argument(uc_engine* uc, const SyscallFrame& frame, const std::size_t index,
                         std::uint64_t& value)
{
    if (index >= kFrameStackArgCount) {
        return false;
    }
    if (frame.stack_args != nullptr) {
        value = (*frame.stack_args)[index];
        return true;
    }
    return read_guest_memory(uc, frame.rsp + kStackArgsOffset + 8 * index, &value, sizeof value);
}

bool read_stack_argument_u32(uc_engine* uc, const SyscallFrame& frame, const std::size_t index,
                             std::uint32_t& value)
{
    if (index >= kFrameStackArgCount) {
        return false;
    }
    if (frame.stack_args != nullptr) {
        value = static_cast<std::uint32_t>((*frame.stack_args)[index]);
        return true;
    }
    return read_guest_memory(uc, frame.rsp + kStackArgsOffset + 8 * index, &value, sizeof value);
}

PolicyTable::PolicyTable()
{
    for (const auto& synthetic : kSyntheticSyscalls) {
        set_builtin(synthetic.number, synthetic.builtin);
    }
}

void PolicyTable::set_builtin(const SyscallNumber number, const BuiltinHandler handler)
{
    set_entry(number, PolicyEntry{EntryKind::kHandler, kStatusSuccess, handler});
}

void PolicyTable::set_entry(const SyscallNumber number, const PolicyEntry& entry)
{
    entries_[number] = entry;
}

const PolicyEntry& PolicyTable::entry_for(const SyscallNumber number) const
{
    static const PolicyEntry kDefaultDeny{};
    const auto it = entries_.find(number);
    return it != entries_.end() ? it->second : kDefaultDeny;
}

bool PolicyTable::contains(const SyscallNumber number) const
{
    return entries_.find(number) != entries_.end();
}

SyscallOutcome dispatch_syscall(const PolicyTable& table, uc_engine* uc, const SyscallFrame& frame,
                                const WriteSink& sink)
{
    const auto& entry = table.entry_for(frame.number);
    if (entry.kind == EntryKind::kReject) {
        return SyscallOutcome{.status = entry.reject_status, .rejected = true};
    }
    if (entry.builtin == BuiltinHandler::kNone) {
        // A handler entry registered without semantics: deny, loudly
        // deterministic, never fall through to number guessing.
        return SyscallOutcome{.status = kStatusAccessDenied, .rejected = true};
    }

    SyscallOutcome outcome{.status = kStatusSuccess};
    // Arguments 5..9, filled per handler by read_stack_arguments: one
    // declaration serves every case (a per-case local would cross case labels).
    std::array<std::uint64_t, kStackArgCount> stack_args{};
    switch (entry.builtin) {
    case BuiltinHandler::kTerminateProcess:
        // NtTerminateProcess(NULL) marks the process terminating and returns
        // STATUS_PENDING to the surviving caller - the full teardown
        // (LdrShutdownProcess, DLL detach callbacks) then continues on the
        // native path before the final NtTerminateProcess(-1). Only the
        // explicit current-process handle (-1) ends the replay here.
        if (frame.rcx == 0) {
            outcome.status = kStatusPending;
            break;
        }
        outcome.terminate = true;
        outcome.exit_code = static_cast<std::uint32_t>(frame.rdx);
        break;
    case BuiltinHandler::kDelayExecution:
        break; // no-op by contract: the guest keeps running immediately
    case BuiltinHandler::kWriteFile: {
        // NtWriteFile(FileHandle=rcx, Event=rdx, ApcRoutine=r8, ApcContext=r9,
        // IoStatusBlock=[rsp+0x28], Buffer=[rsp+0x30], Length=[rsp+0x38],
        // ByteOffset=[rsp+0x40], Key=[rsp+0x48]): Buffer is a pointer, Length a
        // ULONG and ByteOffset a pointer, all in the stack argument window.
        //
        // Every value here is guest input, so nothing reaches a host allocation
        // before it is bounded. Length is a ULONG: the upper four bytes of its
        // 8-byte slot are padding, and a qword read folds that padding into the
        // count (the `-h` replay read 0x2ea000001e3 for a 483-byte console
        // write - a ~2.9 TiB request). read_stack_argument_u32 reads the four
        // bytes the guest stores.
        //
        // The whole path is pre-validated before the allocation: the length cap
        // is the outer bound, and the Buffer span is proven readable against
        // the live mapping first, because a vector sized from a legal-but-
        // unmapped length would still allocate before the failed copy. A refused
        // span answers ACCESS_VIOLATION with no allocation at all.
        std::uint32_t length = 0;
        if (!read_stack_argument_u32(uc, frame, 2, length)) {
            outcome.status = kStatusAccessViolation;
            break;
        }
        if (length == 0) {
            break; // a zero-length write has nothing to serve
        }
        if (length > kMaxWriteBytes) {
            outcome.status = kStatusInvalidParameter;
            break;
        }
        std::uint64_t buffer_va = 0;
        if (!read_stack_argument(uc, frame, 1, buffer_va)) { // argument 6: Buffer
            outcome.status = kStatusAccessViolation;
            break;
        }
        // Parse trace ([sysarg], default off): the width-corrected length and
        // the slot it came from. This is the channel that made the original
        // defect visible, so it stays for the next audit.
        std::uint64_t slot_raw = 0;
        static_cast<void>(read_stack_argument(uc, frame, 2, slot_raw));
        engine::diag::emit(sheller::log::level::kDebug, engine::diag::sysarg_on(),
                           "[sysarg] NtWriteFile rsp=0x{:x} win={} length32=0x{:x} buffer=0x{:x} "
                           "slot_raw=0x{:x}",
                           frame.rsp, frame.stack_args != nullptr, length, buffer_va, slot_raw);
        // Readability before allocation: the span must be inside the live
        // mapping (uc_mem_read alone is not a permission test - it succeeds on
        // UC_PROT_NONE), so a guest cannot make the host allocate for a Buffer
        // it never had. Only after the span is proven does the copy allocate.
        if (!engine::guest_span_mapped(uc, buffer_va, length) ||
            !guest_span_readable(uc, buffer_va, length)) {
            outcome.status = kStatusAccessViolation;
            break;
        }
        std::vector<std::uint8_t> bytes(static_cast<std::size_t>(length));
        if (!read_guest_memory(uc, buffer_va, bytes.data(), bytes.size())) {
            outcome.status = kStatusAccessViolation;
            break;
        }
        sink.write_bytes(bytes.data(), bytes.size());
        break;
    }
    case BuiltinHandler::kAccept:
        break; // succeed with no side effects
    case BuiltinHandler::kWaitAlertByThreadId:
        // no timeout pointer: the uncontended wait completes immediately;
        // with a timeout the alert never arrives in a single-threaded world
        if (frame.rdx != 0) {
            outcome.status = kStatusTimeout;
        }
        break;
    case BuiltinHandler::kAllocateMemory: {
        // NtAllocateVirtualMemory(ProcessHandle, *BaseAddress, ZeroBits,
        // *RegionSize, AllocationType, Protect): args in r10/rdx/r8/r9,
        // AllocationType at [rsp+0x28] and Protect at [rsp+0x30]. Parse the
        // request only; the engine maps the range and answers the
        // out-parameters. The Protect value rides along in the outcome for
        // the behavior layer's RWX-request signal.
        //
        // The two in/out slots are ULONG_PTR: 4 bytes under an x86 guest, 8
        // under x64. Reading them at one fixed width either folded the
        // neighbour slot into the request or would overwrite it on the
        // answer - the x86 shells issue adjacent `ULONG` out-slots.
        const std::size_t width = guest_pointer_bytes(uc);
        std::uint64_t requested_base = 0;
        std::uint64_t requested_size = 0;
        if (width == 4) {
            std::uint32_t base32 = 0;
            std::uint32_t size32 = 0;
            if (!read_guest_memory(uc, frame.rdx, &base32, sizeof base32) ||
                !read_guest_memory(uc, frame.r9, &size32, sizeof size32)) {
                outcome.status = kStatusAccessViolation;
                break;
            }
            requested_base = base32; // zero-extended: the x86 guest address space
            requested_size = size32;
        } else {
            if (!read_guest_memory(uc, frame.rdx, &requested_base, sizeof requested_base) ||
                !read_guest_memory(uc, frame.r9, &requested_size, sizeof requested_size)) {
                outcome.status = kStatusAccessViolation;
                break;
            }
            // Upper bound, x64 only: this path has no address-space ceiling of
            // its own (it starts at kAllocationBaseStart and bumps), and the
            // ledger allocates one dirty byte per page of the request - so a
            // guest RegionSize of 2^63 would reach uc_mem_map and
            // page_dirty.assign before failing. The x86 path is already bounded
            // by its 4 GiB checks and the allocation band below, so its verdicts
            // (a request past the band answers NO_MEMORY from the applier) stay
            // untouched. The cap sits far above any real loader request - the
            // captured corpus allocates 4-8 KB.
            if (((requested_size + kAllocationPageMask) & ~kAllocationPageMask) >
                kMaxAllocationBytes) {
                outcome.status = kStatusInvalidParameter;
                break;
            }
        }
        // The alignment arithmetic runs at 64 bits for both widths, then the
        // x86 answer must still fit the 4-byte slot it was asked for.
        requested_size = (requested_size + kAllocationPageMask) & ~kAllocationPageMask;
        if (requested_size == 0) {
            outcome.status = kStatusInvalidParameter;
            break;
        }
        if (width == 4) {
            constexpr std::uint64_t kX86AddressSpace = 0x100000000ull;
            constexpr std::uint64_t kX86PageMask = 0xFFFull;
            // The lowest base a 32-bit guest may place a region at - below it
            // sits the reserved 64KB NULL range.
            constexpr std::uint64_t kX86LowestUserBase = 0x10000ull;
            // An unrepresentable size (the rounded value needs bit 32), a
            // preference below the user range or off page alignment, or a
            // preference/rounded span that leaves the 32-bit address space is
            // answered as a parameter error, before anything is mapped.
            if (requested_size > address_limit_for(width) ||
                (requested_base != 0 && (requested_base < kX86LowestUserBase ||
                                         requested_base > address_limit_for(width) - kX86PageMask ||
                                         (requested_base & kX86PageMask) != 0 ||
                                         requested_base > kX86AddressSpace - requested_size))) {
                outcome.status = kStatusInvalidParameter;
                break;
            }
        }
        std::uint32_t allocation_protect = 0;
        // Protect is argument 6, a ULONG even on x64.
        static_cast<void>(read_stack_argument_u32(uc, frame, 1, allocation_protect));
        // AllocationType is argument 5, also a ULONG.
        std::uint32_t allocation_type = 0;
        static_cast<void>(read_stack_argument_u32(uc, frame, 0, allocation_type));
        outcome.map_base = requested_base;
        outcome.map_size = requested_size;
        outcome.alloc_protection = allocation_protect;
        outcome.alloc_type = allocation_type;
        break;
    }
    case BuiltinHandler::kQueryZero: {
        // NtQuery* (info buffer = r8, length = r9, return-length = stack
        // arg 5): zero the verdict fields. The debug-port and debug-flags
        // checks inside the real dispatcher route the whole exception to
        // the phantom-debugger path when the buffer holds stale stack
        // garbage; zeroed means no debugger, no port, no job.
        // ReturnLength reports the bytes actually written (the real kernel
        // always fills it in) - strict callers in the loader's KnownDll load
        // path treat a zero ReturnLength as a failed query and abort the
        // load with FAST_FAIL_FATAL_APP_EXIT (packed corpus, 2026-09-30).
        const auto length =
            frame.r9 < kQueryZeroBytes ? static_cast<std::size_t>(frame.r9) : kQueryZeroBytes;
        if (length != 0) {
            std::array<std::uint8_t, kQueryZeroBytes> zeros{};
            uc_mem_write(uc, frame.r8, zeros.data(), length);
        }
        std::uint64_t return_length_pointer = 0;
        if (read_stack_argument(uc, frame, 0, return_length_pointer) &&
            return_length_pointer != 0) {
            const std::uint64_t written = length;
            uc_mem_write(uc, return_length_pointer, &written, sizeof written);
        }
        break;
    }
    case BuiltinHandler::kProtectVirtualMemory: {
        // NtProtectVirtualMemory(ProcessHandle, *BaseAddress, *Size,
        // NewProtect, *OldProtect): BaseAddress and NumberOfBytesToProtect
        // are pointers to the caller's values (rdx/r8), NewProtect travels
        // by value in r9, the old-protect pointer is on the stack. The
        // engine applies the protection to the ledger (the unicorn region
        // stays read-only so the first write still faults into the dirty
        // tracker) and answers the out-parameters.
        std::uint64_t base = 0;
        std::uint64_t size = 0;
        std::uint64_t old_protect_pointer = 0;
        if (!read_guest_memory(uc, frame.rdx, &base, sizeof base) ||
            !read_guest_memory(uc, frame.r8, &size, sizeof size) || size == 0 ||
            !read_stack_argument(uc, frame, 0, old_protect_pointer)) {
            outcome.status = kStatusAccessViolation;
            break;
        }
        const std::uint32_t new_protect = static_cast<std::uint32_t>(frame.r9);
        outcome.protect_base = base;
        outcome.protect_size = size;
        outcome.protect_protection = new_protect;
        if (old_protect_pointer != 0) {
            uc_mem_write(uc, old_protect_pointer, &new_protect, sizeof new_protect);
        }
        break;
    }
    case BuiltinHandler::kCreateThreadEx: {
        // The handler only parses; the engine builds the thread (same split
        // as kAllocateMemory) and writes the synthetic handle to *out. The
        // out-pointer is rcx in both ABIs; the remaining arguments depend
        // on who is calling:
        //
        // - Synthetic contract number (kNumberCreateThreadEx): rcx/arg0 =
        //   ThreadHandle* out, rdx/arg1 = StartRoutine, r8/arg2 = Argument.
        // - Real NtCreateThreadEx number (the policy seeds this same builtin
        //   by name, run.cpp seed loop), called through ntdll
        //   (kernel32!CreateThread -> kernelbase -> ntdll!NtCreateThreadEx):
        //   rcx = ThreadHandle*, rdx = DesiredAccess, r8 = ObjectAttributes,
        //   r9 = ProcessHandle, with StartRoutine and Argument in stack
        //   slots 0 and 1. Reading frame.rdx as the start address (issue 17:
        //   DesiredAccess = THREAD_ALL_ACCESS = 0x1fffff) sent the thread to
        //   a fetch fault on a zeroed page.
        //
        // The discriminator is the call site, not the number: only a
        // syscall executing inside the guest's ntdll image gets the real
        // ABI. Sample-issued calls - including crafted stubs that predate
        // the ABI fix and place StartRoutine in rdx on the real number -
        // keep the register contract, preserving their byte-for-byte
        // behavior. Real-ABI stack args that cannot be read fail closed:
        // no thread, no TEB/stack mapping consumed.
        outcome.thread_handle_ptr = frame.rcx;
        if (frame.number == kNumberCreateThreadEx || !frame.caller_in_ntdll) {
            outcome.thread_create = true;
            outcome.thread_start = frame.rdx;
            outcome.thread_argument = frame.r8;
            break;
        }
        if (!read_stack_arguments(uc, frame, stack_args)) {
            outcome.status = kStatusAccessViolation;
            break;
        }
        outcome.thread_create = true;
        outcome.thread_start = stack_args[0];
        outcome.thread_argument = stack_args[1];
        break;
    }
    case BuiltinHandler::kTerminateThread:
        // (Handle, ExitCode): ends the calling thread only
        outcome.terminate_thread = true;
        outcome.exit_code = static_cast<std::uint32_t>(frame.rdx);
        break;
    case BuiltinHandler::kWaitSingle:
    case BuiltinHandler::kWaitMultiple:
        // deterministic simplification: the engine
        // yields the thread once and satisfies the wait on resume
        outcome.blocking = true;
        break;
    case BuiltinHandler::kRaiseException:
        // (Record, Context, FirstChance): the engine re-dispatches or
        // terminates; the syscall's own return never reaches the guest
        outcome.raise = true;
        break;
    case BuiltinHandler::kQueryVirtualMemory:
        // (ProcessHandle, BaseAddress, InformationClass, Buffer, Length,
        // ReturnLength): the engine answers MemoryBasicInformation from its
        // region map; other information classes are rejected
        outcome.query_virtual = true;
        break;
    case BuiltinHandler::kContinue:
        // (Context, RaiseAlert): the engine applies the CONTEXT and resumes
        // at its Eip; the syscall's own return never reaches the guest
        outcome.continue_ctx = true;
        break;
    case BuiltinHandler::kOpenSection:
        // NtOpenSection(OutHandle=rcx, AccessMask=rdx, ObjectAttributes=r8):
        // the engine resolves the object name against its section table
        // (KnownDLL membership) and writes the out-handle.
        outcome.open_section = true;
        outcome.section_handle_out = frame.rcx;
        outcome.section_objattr = frame.r8;
        break;
    case BuiltinHandler::kCreateSection:
        // NtCreateSection(OutHandle=rcx, Access=rdx, ObjectAttributes=r8,
        // *MaximumSize=r9, Protect=[rsp+0x28], AllocAttr=[rsp+0x30],
        // File=[rsp+0x38]): pagefile-backed create with an optional name -
        // always succeeds into the engine's handle table. The File stack
        // argument makes it an image-section create: the engine binds the
        // captured host file bytes (the real loader's non-KnownDll DLL
        // loads always arrive this way - the native \KnownDlls open of a
        // non-resident DLL fails with OBJECT_NAME_NOT_FOUND and the loader
        // falls back to the file path).
        outcome.create_section = true;
        outcome.section_handle_out = frame.rcx;
        outcome.section_objattr = frame.r8;
        static_cast<void>(read_guest_memory(uc, frame.r9, &outcome.section_maxsize,
                                            sizeof outcome.section_maxsize));
        static_cast<void>(read_stack_argument(uc, frame, 2, outcome.section_file_handle));
        break;
    case BuiltinHandler::kCreateFile:
        // NtCreateFile(*FileHandle=rcx, Access=rdx, OBJECT_ATTRIBUTES=r8,
        // IoStatusBlock=r9, ...): the engine resolves ObjectName against the
        // host filesystem and writes the out-handle (or OBJECT_NAME_NOT_FOUND
        // when the host file is absent - the loader's DLL probes then keep
        // the real failure path).
        outcome.create_file = true;
        outcome.file_handle_out = frame.rcx;
        outcome.file_io_status = frame.r9;
        outcome.file_objattr = frame.r8;
        break;
    case BuiltinHandler::kReadFile: {
        // NtReadFile(FileHandle=rcx, Event=rdx, Apc=r8, ApcCtx=r9,
        // IoStatusBlock=[rsp+0x28], Buffer=[rsp+0x30], Length=[rsp+0x38],
        // ...): the engine serves host file bytes into the buffer and fills
        // the IO_STATUS_BLOCK (Information = bytes transferred).
        outcome.read_file = true;
        outcome.read_handle = frame.rcx;
        // The legacy IOSB write targets the slot itself.
        outcome.read_io_status = frame.rsp + kStackArgsOffset;
        static_cast<void>(read_stack_argument(uc, frame, 1, outcome.read_buffer)); // Buffer
        // Length is a ULONG like NtWriteFile's: read four bytes, not the qword.
        // A qword read would take the padding above it into the count and ask
        // the engine to serve (and advance the file offset by) more than the
        // caller requested - the same slot-width defect as the write path.
        std::uint32_t read_length = 0;
        if (!read_stack_argument_u32(uc, frame, 2, read_length)) {
            outcome.status = kStatusAccessViolation;
            break;
        }
        outcome.read_length = read_length;
        break;
    }
    case BuiltinHandler::kQueryInformationFile:
        // NtQueryInformationFile(FileHandle=rcx, IoStatusBlock=rdx,
        // FileInformation=r8, Length=r9, Class=[rsp+0x28]): the engine
        // answers FileStandardInformation (size) from its file table.
        outcome.query_file = true;
        outcome.query_file_handle = frame.rcx;
        outcome.query_file_iosb = frame.rdx;
        outcome.query_file_out = frame.r8;
        outcome.query_file_len = frame.r9;
        static_cast<void>(read_stack_argument(uc, frame, 0, outcome.query_file_class));
        break;
    case BuiltinHandler::kQueryAttributesFile:
        // NtQueryAttributesFile(OBJECT_ATTRIBUTES=rcx,
        // FILE_NETWORK_OPEN_INFORMATION=rdx): the engine resolves the name
        // against the host filesystem and fills the information block.
        outcome.query_attributes = true;
        outcome.attributes_objattr = frame.rcx;
        outcome.attributes_out = frame.rdx;
        break;
    case BuiltinHandler::kClose:
        // NtClose(Handle): always succeeds; the engine applier releases the
        // file object's retained bytes when the handle names one (the table
        // slot stays, so later uses answer INVALID_HANDLE).
        outcome.status = kStatusSuccess;
        outcome.close_handle = true;
        break;
    case BuiltinHandler::kOpenEvent: {
        // NtOpenEvent(*Handle=rcx, ...): deterministic constant handle in a
        // dedicated range - nothing in the engine dereferences event
        // handles, so a table is unnecessary state. Fail-soft: an
        // unwritable out-pointer keeps the default reject.
        constexpr std::uint64_t kEventHandle = 0x5ECB0001;
        if (uc_mem_write(uc, frame.rcx, &kEventHandle, sizeof kEventHandle) == UC_ERR_OK) {
            outcome.status = kStatusSuccess;
        } else {
            outcome.status = kStatusAccessViolation;
        }
        break;
    }
    case BuiltinHandler::kCreateEvent: {
        // NtCreateEvent(*EventHandle=rcx, DesiredAccess, ObjectAttributes,
        // EventType): the same deterministic constant handle as NtOpenEvent
        // (no event object namespace, no "already exists" distinction). The
        // handle is written at the guest pointer width; the whole output span
        // must be mapped first - an invalid span answers ACCESS_VIOLATION
        // with zero write-back instead of faulting the run.
        constexpr std::uint64_t kEventHandle = 0x5ECB0001;
        const std::size_t width = guest_pointer_bytes(uc);
        const std::uint64_t pointer = frame.rcx;
        bool written = false;
        if (pointer != 0 && pointer <= address_limit_for(width) - (width - 1)) {
            std::array<std::uint8_t, sizeof(std::uint64_t)> probe{};
            if (read_guest_memory(uc, pointer, probe.data(), width)) {
                written = uc_mem_write(uc, pointer, &kEventHandle, width) == UC_ERR_OK;
            }
        }
        outcome.status = written ? kStatusSuccess : kStatusAccessViolation;
        break;
    }
    case BuiltinHandler::kDuplicateObject:
        // NtDuplicateObject(SourceProcess=rcx, SourceHandle=rdx,
        // TargetProcess=r8, *TargetHandle=r9): parse only - the engine
        // applier matches the pseudo process/thread handles per guest width,
        // validates the out-span on the write ledger and writes the per-kind
        // copy handle (the policy layer owns no guest ledger access here).
        outcome.duplicate_object = true;
        outcome.dup_source_process = frame.rcx;
        outcome.dup_source_handle = frame.rdx;
        outcome.dup_target_process = frame.r8;
        outcome.dup_target_handle = frame.r9;
        break;
    case BuiltinHandler::kQueryPerformanceCounter:
        // NtQueryPerformanceCounter(PLARGE_INTEGER Counter=rcx,
        // PLARGE_INTEGER Frequency=rdx optional): parse only - the engine
        // answers the counter from the virtual clock and the frequency from
        // the clock policy (a nonzero container-pinned value), keeping the
        // whole QPC face a pure function of the block count.
        outcome.query_performance = true;
        outcome.qpc_counter_ptr = frame.rcx;
        outcome.qpc_frequency_ptr = frame.rdx;
        break;
    case BuiltinHandler::kMapViewOfSection:
        // NtMapViewOfSection(Handle=rcx, Process=rdx, *BaseAddress=r8,
        // *ZeroBits=r9, CommitSize=[rsp+0x28], *SectionOffset=[rsp+0x30],
        // *ViewSize=[rsp+0x38], ...): the engine maps the bound view -
        // honoring a requested base and answering both out-parameters.
        // *ViewSize is a POINTER stored in the seventh argument slot: the
        // loader passes &LdrEntry->ViewSize there, and a size answered
        // anywhere else leaves that LDR size field at zero - the post-map
        // RtlImageNtHeaderEx(base, 0) deep validation then fails the load
        // with STATUS_INVALID_IMAGE_FORMAT.
        outcome.map_view = true;
        outcome.map_view_handle = frame.rcx;
        outcome.map_view_base_ptr = frame.r8;
        {
            if (read_stack_arguments(uc, frame, stack_args)) {
                outcome.map_view_size_ptr = stack_args[2]; // argument 7: *ViewSize
            }
            // unreadable stack = no size answer; the engine keeps the base
            // answer and the load fails cleanly on its own validation
        }
        break;
    case BuiltinHandler::kNone:
        outcome.status = kStatusAccessDenied;
        outcome.rejected = true;
        break;
    }
    return outcome;
}

} // namespace sheller::syscalls
