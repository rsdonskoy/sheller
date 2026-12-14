// Guest syscall policy table - data-driven dispatch for intercepted syscalls
// (default deny, per-number overrides, rejections are
// observable). The table maps a syscall number to either a built-in handler
// or a rejection code; the dispatch function interprets entries against the
// guest machine state.

#ifndef SHELLER_SYSCALLS_POLICY_H
#define SHELLER_SYSCALLS_POLICY_H

#include <array>
#include <cstdint>
#include <map>
#include <string_view>

// Opaque unicorn handle, mirrored from unicorn/unicorn.h (tag uc_struct,
// typedef uc_engine) so this header stays free of that include; identical
// typedef declarations merge per the C++ rules.
struct uc_struct;
typedef struct uc_struct uc_engine;

namespace sheller::syscalls {

using SyscallNumber = std::uint32_t;
using NtStatus = std::uint32_t;

inline constexpr NtStatus kStatusSuccess = 0x00000000;
inline constexpr NtStatus kStatusInvalidParameter = 0xC000000D;
inline constexpr NtStatus kStatusAccessDenied = 0xC0000022;
inline constexpr NtStatus kStatusAccessViolation = 0xC0000005;
inline constexpr NtStatus kStatusNoMemory = 0xC0000017;
inline constexpr NtStatus kStatusInvalidHandle = 0xC0000008;
inline constexpr NtStatus kStatusInfoLengthMismatch = 0xC0000004;
inline constexpr NtStatus kStatusObjectNameNotFound = 0xC0000034;
inline constexpr NtStatus kStatusPending = 0x00000103;
inline constexpr NtStatus kStatusTimeout = 0x00000102;
// The loader's AppPolicy preamble opens the calling
// thread's impersonation token; the native desktop answer for a plain main
// thread is STATUS_NO_TOKEN (not ACCESS_DENIED - the real denial sends the
// caller down an error branch the desktop never walks).
inline constexpr NtStatus kStatusNoToken = 0xC000007C;

// The largest byte count a handler will materialise in a host buffer for a
// guest-supplied write. NtWriteFile's Length is a ULONG (4 bytes), which
// permits 4 GiB, so the type alone is not a bound a host can honour: this is
// the explicit cap the handler checks first. 64 MiB is deliberately above
// kMaxSectionBytes (32 MiB, the image cap) because a write payload may
// legitimately exceed one image, while still keeping the host allocation
// bounded. Anything above answers STATUS_INVALID_PARAMETER instead of letting
// the host attempt the request (see the change's evidence trace: a guest
// ULONG of 483 bytes once arrived as 0x2ea000001e3 after a wide-slot read).
inline constexpr std::uint64_t kMaxWriteBytes = 0x4000000; // 64 MiB

// The largest region a single NtAllocateVirtualMemory request may ask the engine
// to map. The x64 path has no address-space ceiling of its own, and the write
// ledger allocates one dirty byte per page of the request, so an unbounded
// RegionSize reaches uc_mem_map and page_dirty.assign before it can fail. 256
// MiB sits far above any real loader request (the captured corpus asks for
// 4-8 KB) and above the x86 allocation band, while keeping the host allocation
// bounded. The x86 path keeps its stricter 4 GiB address-space checks below.
inline constexpr std::uint64_t kMaxAllocationBytes = 0x10000000; // 256 MiB

// Synthetic numbers shared with the ml64 sample (
// real Windows numbers drift per build and join as plain data entries later).
inline constexpr SyscallNumber kNumberWriteFile = 0x1000;
inline constexpr SyscallNumber kNumberDelayExecution = 0x1001;
inline constexpr SyscallNumber kNumberTerminateProcess = 0x1002;
// Thread-class synthetic numbers (sample contract)
inline constexpr SyscallNumber kNumberCreateThreadEx = 0x1003;
inline constexpr SyscallNumber kNumberTerminateThread = 0x1004;
inline constexpr SyscallNumber kNumberWaitSingle = 0x1005;

enum class EntryKind : std::uint8_t {
    kHandler, // built-in minimal handler
    kReject,  // refuse with the entry's NTSTATUS
};

// Semantic handler of a kHandler entry: dispatch runs the table entry's
// builtin, never the raw syscall number, so the same semantics can be
// registered on any number (synthetic or the real build-specific one).
enum class BuiltinHandler : std::uint8_t {
    kNone, // registered without semantics: defaults to deny
    kWriteFile,
    kDelayExecution,
    kTerminateProcess,
    kAccept, // succeed with no side effects
    kAllocateMemory,
    kQueryZero,
    kProtectVirtualMemory,
    // Thread-class semantics
    kCreateThreadEx,  // real thread creation (engine applies)
    kTerminateThread, // end the calling thread only
    kWaitSingle,      // block-yield once, then satisfied
    kWaitMultiple,    // same shape as kWaitSingle
    // NtRaiseException - the kernel re-dispatches the passed record
    // against the passed context and a last-chance raise never returns. The
    // engine applies both (ntdll's no-handler path calls it directly; a
    // plain rejection makes ntdll's raise path recurse forever).
    kRaiseException,
    // NtQueryVirtualMemory - ntdll's image-lookup fallback for
    // PCs outside every registered function table queries the memory region
    // (the loader route's ntdll data is never populated, so the dispatch
    // walk depends on this answer). The engine answers MemoryBasicInformation
    // from its region map.
    kQueryVirtualMemory,
    // NtContinue - x86 dispatch resumes the interrupted context
    // through this syscall (KiUserExceptionDispatcher's tail). The engine
    // applies the passed CONTEXT to the machine and resumes at its Eip;
    // like NtRaiseException it never returns into the caller's flow.
    kContinue,
    // Section objects and mapped views. The
    // handlers only parse - the engine owns the deterministic section handle
    // table, issues the handles and maps the views.
    kOpenSection,      // NtOpenSection: named open, existence required
    kCreateSection,    // NtCreateSection: pagefile-backed create, optional name
    kMapViewOfSection, // NtMapViewOfSection: map the bound view
    // Minimal file semantics. The handler parses the
    // request; the engine owns the deterministic file handle table and the
    // host-side byte source (same split as the section family).
    kCreateFile,           // NtCreateFile/NtOpenFile: open the named host file
    kReadFile,             // NtReadFile: serve bytes from the bound host file
    kClose,                // NtClose: release the deterministic handle
    kQueryInformationFile, // NtQueryInformationFile: FileStandardInformation
    kQueryAttributesFile,  // NtQueryAttributesFile: existence + basic attrs
    // NtOpenEvent of a named notification event the
    // real loader's post-map policy flow checks for. The engine has no event
    // object namespace; the answer is a deterministic constant handle that
    // nothing dereferences (NtClose is unconditional, kWaitSingle is a
    // bounded no-op) - a denial makes the loader treat the check as fatal.
    kOpenEvent, // NtOpenEvent: deterministic handle, no event state
    // NtCreateEvent(*EventHandle, DesiredAccess, ObjectAttributes, EventType):
    // same dedicated constant event handle as kOpenEvent - no event object
    // namespace and no "already exists" distinction. The out-span is checked
    // against the guest region map before the write-back (fail-soft).
    kCreateEvent,
    // NtDuplicateObject(SourceProcess, SourceHandle, TargetProcess,
    // *TargetHandle): the pseudo-handle self-duplication the shell corpus
    // issues. The policy case parses only - the engine applier matches the
    // pseudo values per guest width, validates the out-span on the write
    // ledger and writes the per-kind copy handle.
    kDuplicateObject,
    // NtQueryPerformanceCounter(PLARGE_INTEGER out
    // rcx, PLARGE_INTEGER frequency out rdx). The loader's mapped-module
    // path issues it; the replay answers "time stands still" - deterministic
    // zeros, no host clock reads.
    kQueryPerformanceCounter,
    // NtWaitForAlertByThreadId(Address rcx, PLARGE_INTEGER Timeout rdx):
    // the loader-lock wait the Ldr init path spins on. The world is
    // single-threaded: with no timeout the uncontended wait completes
    // immediately (nothing can post an alert); with a timeout the alert
    // never arrives, so the deterministic answer is STATUS_TIMEOUT - the
    // same removal path a real expiry takes. Answering success to a timed
    // wait would report an alert that never happened and leave the
    // caller's waiter bookkeeping unreleased.
    kWaitAlertByThreadId,
};

// The synthetic numbers: a block reserved above every number a real ntdll
// stub carries, so a sample that writes its own syscall immediate keys the
// policy on a constant no Windows build can shift. One row is the whole
// agreement for one number - the policy registers the builtin, the renders
// take the name - so a number cannot enter the dispatch table unnamed. The
// stub enumeration cannot produce these: nothing in the guest carries them.
struct SyntheticSyscall {
    SyscallNumber number{};
    std::string_view name{};
    BuiltinHandler builtin{BuiltinHandler::kNone};
};

// Keys reference the constants above so each number stays declared once. The
// sample asm writes the same values as instruction immediates; those are
// frozen corpus data (captured snapshots and the golden streams carry them),
// which is why the block never moves.
inline constexpr std::array<SyntheticSyscall, 6> kSyntheticSyscalls{{
    {kNumberWriteFile, "NtWriteFile", BuiltinHandler::kWriteFile},
    {kNumberDelayExecution, "NtDelayExecution", BuiltinHandler::kDelayExecution},
    {kNumberTerminateProcess, "NtTerminateProcess", BuiltinHandler::kTerminateProcess},
    {kNumberCreateThreadEx, "NtCreateThreadEx", BuiltinHandler::kCreateThreadEx},
    {kNumberTerminateThread, "NtTerminateThread", BuiltinHandler::kTerminateThread},
    {kNumberWaitSingle, "NtWaitForSingleObject", BuiltinHandler::kWaitSingle},
}};

struct PolicyEntry {
    EntryKind kind{EntryKind::kReject};
    NtStatus reject_status{kStatusAccessDenied};
    BuiltinHandler builtin{BuiltinHandler::kNone};
};

// Register state at the syscall interception point, laid out for handlers.
inline constexpr std::size_t kFrameStackArgCount = 5; // arguments 5..9

struct SyscallFrame {
    std::uint32_t number{}; // eax
    std::uint32_t tid{0};   // executing thread (scheduler; 0 = main)
    std::uint64_t rip{};    // address of the syscall instruction itself
    std::uint64_t rcx{};
    std::uint64_t r10{};
    std::uint64_t rdx{};
    std::uint64_t r8{};
    std::uint64_t r9{};
    std::uint64_t rsp{};
    // True when the intercepted syscall instruction executes inside the
    // guest's ntdll image (the kernel32/kernelbase -> ntdll path). The
    // kCreateThreadEx parse uses it to select the real NtCreateThreadEx
    // ABI (StartRoutine on the stack): a sample-issued syscall - crafted
    // stubs included - keeps the register contract, which is the parse
    // every pre-ABI-fix corpus was built against. Filled by the engine's
    // dispatch_one_syscall chokepoint (region-map scan, ORed with any
    // caller pre-stamp - the x86 int-2e path stamps the transition-gate
    // call directly, its rip sitting on the engine stub page); policy-
    // layer probes set it by hand.
    bool caller_in_ntdll{};
    // Arguments 5..9. The x86 int-2E marshalling supplies them out of band
    // (the guest stack carries 4-byte values, so widening them into guest
    // memory would write bytes the syscall must not touch); null means the
    // x64 shape reads them from the guest stack at RSP+0x28.
    std::array<std::uint64_t, kFrameStackArgCount>* stack_args{};
};

struct SyscallOutcome {
    NtStatus status{kStatusSuccess};
    bool rejected{};  // answered with a rejection code
    bool terminate{}; // NtTerminateProcess: engine must stop
    std::uint32_t exit_code{};
    // kAllocateMemory (NtAllocateVirtualMemory): the handler only parses the
    // request - rounded size plus requested base (0 = caller has no base
    // preference). The engine owns guest address space: it maps the range,
    // writes the out-parameters and joins the region to the write ledger
    // (new-write and new-allocation regions both dump).
    std::uint64_t map_base{};
    std::uint64_t map_size{};
    // kAllocateMemory: the requested page protection ( Protect stack arg) -
    // the behavior layer's RWX-request signal reads it.
    std::uint32_t alloc_protection{};
    // kAllocateMemory: the raw AllocationType (stack arg 1, MEM_RESERVE /
    // MEM_COMMIT / ...). The engine's x64 slot walk answers placement; the
    // type decides whether a colliding explicit base may be relocated at all
    // (a reserve-only request never silently moves).
    std::uint32_t alloc_type{};
    // kProtectVirtualMemory: the handler parses the request (page base and
    // byte size); the engine flips the ledger region writable so the
    // fault-based dirty tracking lets the next write through. The requested
    // protection value rides along for the behavior layer's RWX signal.
    std::uint64_t protect_base{};
    std::uint64_t protect_size{};
    std::uint32_t protect_protection{};
    // Thread-class outcomes. The handler parses the request; the
    // engine applies it (same split as kAllocateMemory).
    bool terminate_thread{};      // kTerminateThread: end the calling thread
    bool blocking{};              // kWait*: yield once, resume satisfied
    bool thread_create{};         // kCreateThreadEx: engine builds the thread
    std::uint64_t thread_start{}; // start routine
    std::uint64_t thread_argument{};
    std::uint64_t thread_handle_ptr{}; // guest ThreadHandle* out-parameter
    // kRaiseException: the engine re-dispatches the raised record
    // against the raised context (first chance) or lands the crash fallback
    // (last chance); the syscall itself never resumes guest control flow.
    bool raise{};
    // kQueryVirtualMemory: the engine answers MemoryBasicInformation
    // from its region map; other information classes are rejected.
    bool query_virtual{};
    // kContinue: the engine applies the passed CONTEXT and resumes at
    // its Eip; the syscall never resumes the caller's flow.
    bool continue_ctx{};
    // The handler parses the request; the engine
    // owns the section handle table (issues handles, maps views).
    bool open_section{};                // kOpenSection: named open, must exist
    bool create_section{};              // kCreateSection: pagefile-backed create
    bool map_view{};                    // kMapViewOfSection
    std::uint64_t section_handle_out{}; // guest *Handle out-parameter
    std::uint64_t section_objattr{};    // guest OBJECT_ATTRIBUTES pointer
    std::uint64_t section_maxsize{};    // *MaximumSize (create; 0 = unparsed)
    // NtCreateSection's FileHandle (stack argument 7).
    // Non-zero means the image-section create is file-backed - the engine
    // binds the section to the captured host file bytes instead of the
    // pagefile zero-fill, which is the shape the real loader's non-KnownDll
    // DLL loads arrive in.
    std::uint64_t section_file_handle{};
    std::uint64_t map_view_handle{};   // SectionHandle in
    std::uint64_t map_view_base_ptr{}; // guest *BaseAddress in/out
    std::uint64_t map_view_size_ptr{}; // guest *ViewSize in/out
    // kCreateFile: NtCreateFile/NtOpenFile request. ObjectName is a guest
    // UNICODE_STRING* (OBJECT_ATTRIBUTES.ObjectName at +0x10); the engine
    // resolves it against the host filesystem and writes the out-handle.
    bool create_file{};
    std::uint64_t file_handle_out{}; // guest *FileHandle out-parameter
    std::uint64_t file_io_status{};  // guest IO_STATUS_BLOCK*
    std::uint64_t file_objattr{};    // guest OBJECT_ATTRIBUTES*
    // kReadFile: NtReadFile request. The engine copies host file bytes into
    // the caller's buffer and writes the legacy IO_STATUS_BLOCK result.
    bool read_file{};
    std::uint64_t read_handle{};    // FileHandle in
    std::uint64_t read_buffer{};    // guest Buffer
    std::uint64_t read_length{};    // Length
    std::uint64_t read_io_status{}; // legacy IOSB destination (argument 5 slot)
    // kQueryInformationFile: the engine answers FileStandardInformation
    // (file size) from the bound host file; other classes reject.
    bool query_file{};
    std::uint64_t query_file_handle{}; // FileHandle in
    std::uint64_t query_file_class{};  // FileInformationClass
    std::uint64_t query_file_out{};    // guest FileInformation buffer
    std::uint64_t query_file_len{};    // Length
    std::uint64_t query_file_iosb{};   // guest IO_STATUS_BLOCK*
    // kClose: the handler answers success unconditionally; the engine applier
    // releases the file object's retained bytes when the handle names one.
    bool close_handle{};
    // kQueryAttributesFile: the engine resolves OBJECT_ATTRIBUTES against
    // the host filesystem and fills FILE_NETWORK_OPEN_INFORMATION.
    bool query_attributes{};
    std::uint64_t attributes_objattr{}; // guest OBJECT_ATTRIBUTES*
    std::uint64_t attributes_out{};     // guest FILE_NETWORK_OPEN_INFORMATION*
    // kQueryPerformanceCounter: the handler parses the request; the engine
    // answers the counter from the virtual clock (base + per-block delta at
    // the current block position) and the frequency from the clock policy.
    bool query_performance{};
    std::uint64_t qpc_counter_ptr{};   // guest PLARGE_INTEGER Counter
    std::uint64_t qpc_frequency_ptr{}; // guest PLARGE_INTEGER Frequency (optional)
    // kDuplicateObject: the handler parses the request only; the engine
    // applier matches the pseudo process/thread handles per guest width,
    // validates the out-span against the write ledger and answers the
    // per-kind copy handle.
    bool duplicate_object{};
    std::uint64_t dup_source_process{}; // SourceProcess (arg0)
    std::uint64_t dup_source_handle{};  // SourceHandle (arg1)
    std::uint64_t dup_target_process{}; // TargetProcess (arg2)
    std::uint64_t dup_target_handle{};  // guest *TargetHandle (arg3)
};

// One stack-resident argument (5..9): the frame's out-of-band window when the
// ABI marshalled it (x86 int-2E), the guest stack slot at RSP+0x28+8*index
// otherwise (x64). The read width is one 8-byte slot - the same shape both
// paths always had.
bool read_stack_argument(uc_engine* uc, const SyscallFrame& frame, std::size_t index,
                         std::uint64_t& value);

// The same slot read as a 32-bit value (a 4-byte guest read on the x64 path,
// the low half of the marshalled slot on the x86 path).
bool read_stack_argument_u32(uc_engine* uc, const SyscallFrame& frame, std::size_t index,
                             std::uint32_t& value);

class PolicyTable {
  public:
    PolicyTable();

    void set_entry(SyscallNumber number, const PolicyEntry& entry);

    // Registers a kHandler entry with the given builtin semantics.
    void set_builtin(SyscallNumber number, BuiltinHandler handler);

    // Unregistered numbers read as default deny (STATUS_ACCESS_DENIED).
    const PolicyEntry& entry_for(SyscallNumber number) const;

    // True when the number carries an explicit entry (a registered builtin or
    // a rejection override). Unknown numbers read the default-deny entry but
    // are not contained - the late name-parsed bindings use this to leave an
    // occupied number's policy untouched.
    [[nodiscard]] bool contains(SyscallNumber number) const;

  private:
    std::map<SyscallNumber, PolicyEntry> entries_;
};

struct WriteSink {
    void* context{};
    void (*write)(void* context, const std::uint8_t* data, std::size_t size);
    void write_bytes(const std::uint8_t* data, std::size_t size) const
    {
        if (write != nullptr) {
            write(context, data, size);
        }
    }
};

// Executes one intercepted syscall against the policy table. Handlers may
// read guest memory and stop the emulation through the unicorn handle.
SyscallOutcome dispatch_syscall(const PolicyTable& table, uc_engine* uc, const SyscallFrame& frame,
                                const WriteSink& sink);

} // namespace sheller::syscalls

#endif // SHELLER_SYSCALLS_POLICY_H
