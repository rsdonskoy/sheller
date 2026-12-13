#include "crash_context.h"

#include "mem_region_map.h"
#include "rebuild_state.h"
#include "write_ledger.h"

#include <sheller/log.h>

#include <Zydis/Zydis.h>
#include <unicorn/unicorn.h>

#include <array>
#include <cstring>
#include <format>
#include <memory>
#include <string>
#include <vector>

namespace sheller::engine {
namespace {

// uc_mem_read fails wholesale when the request straddles a mapping edge; the
// decode only needs the bytes its instructions actually occupy (same shape as
// esp_target's reader).
std::size_t read_bytes_at(uc_engine* const uc, const std::uint64_t va, std::uint8_t* const out,
                          const std::size_t size)
{
    for (std::size_t take = size; take > 0; --take) {
        if (uc_mem_read(uc, va, out, take) == UC_ERR_OK) {
            return take;
        }
    }
    return 0;
}

struct DecodedInsn {
    std::uint64_t va{};
    ZydisDecodedInstruction insn{};
    std::array<ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT> operands{};
    std::string text;
    bool writes_target_reg{};  // an operand writes the transfer register
    bool xfer_to_target_reg{}; // call/jmp r/m64 on the transfer register
};

constexpr std::size_t kWindowBytes = 512;
constexpr std::size_t kMaxDecoded = 160;
using DecodedBlock = std::array<DecodedInsn, kMaxDecoded>;

// One block's decode: forward from its entry, filling `decoded` until the
// executed extent (`extent`; 0 = unknown, the window caps it), the window
// ends, the decode fails, or the cap lands. Returns the instruction count.
// The Zydis mode comes from the run's guest mode.
std::size_t decode_block(uc_engine* const uc, const std::uint64_t va, const std::uint32_t extent,
                         const bool x64, DecodedBlock& decoded, ZydisFormatter& formatter)
{
    std::array<std::uint8_t, kWindowBytes> bytes{};
    const std::size_t want = extent != 0 && extent < kWindowBytes ? extent : kWindowBytes;
    const std::size_t avail = read_bytes_at(uc, va, bytes.data(), want);
    if (avail == 0) {
        return 0;
    }
    ZydisDecoder decoder{};
    if (x64) {
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    } else {
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);
    }
    const auto target_reg = x64 ? ZYDIS_REGISTER_RAX : ZYDIS_REGISTER_EAX;
    std::size_t count = 0;
    std::size_t off = 0;
    std::uint64_t pos = va;
    while (off < avail && count < decoded.size()) {
        auto& d = decoded[count];
        if (ZydisDecoderDecodeFull(&decoder, bytes.data() + off, avail - off, &d.insn,
                                   d.operands.data()) != ZYAN_STATUS_SUCCESS) {
            break;
        }
        d.va = pos;
        std::array<char, 128> buffer{};
        if (ZydisFormatterFormatInstruction(&formatter, &d.insn, d.operands.data(),
                                            d.insn.operand_count, buffer.data(), buffer.size(), pos,
                                            nullptr) != ZYAN_STATUS_SUCCESS) {
            d.text.clear();
        } else {
            d.text = buffer.data();
        }
        for (std::size_t i = 0; i < d.insn.operand_count; ++i) {
            const auto& operand = d.operands[i];
            if (operand.type != ZYDIS_OPERAND_TYPE_REGISTER || operand.reg.value != target_reg) {
                continue;
            }
            if ((operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
                d.writes_target_reg = true;
            }
            if (i == 0 &&
                (d.insn.mnemonic == ZYDIS_MNEMONIC_CALL ||
                 d.insn.mnemonic == ZYDIS_MNEMONIC_JMP)) {
                d.xfer_to_target_reg = true;
            }
        }
        ++count;
        off += d.insn.length;
        pos += d.insn.length;
    }
    return count;
}

// The region-map module covering the address, "<unattributed>" when none -
// the crash record names its blocks' owners so 0x7ffc...-style addresses
// resolve without a manual map lookup.
std::string module_at(const SyscallRunState& state, const std::uint64_t address)
{
    if (state.region_map == nullptr) {
        return {};
    }
    for (std::size_t i = 0; i < state.region_map->module_count(); ++i) {
        const auto& module = state.region_map->module(i);
        if (address >= module.base && address < module.base + module.size) {
            return std::format("{}+0x{:x}", std::string_view(module.name.data()), address - module.base);
        }
    }
    return {};
}

// Canonical register identity: 64-bit mode collapses the 32-bit aliases
// (a mov ebx, X writes the full rbx), 32-bit mode compares raw.
ZydisRegister canonical_reg(const ZydisRegister reg, const bool x64)
{
    if (!x64) {
        return reg;
    }
    return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, reg);
}

// The last write to `reg` inside one decoded block at instruction indices
// below `before_index` (or the whole block when -1), or -1.
std::int64_t last_reg_write(const DecodedBlock& decoded, const std::size_t count,
                            const std::int64_t before_index, const ZydisRegister reg,
                            const bool x64)
{
    const auto want = canonical_reg(reg, x64);
    const auto limit = before_index < 0 ? static_cast<std::int64_t>(count) : before_index;
    for (std::int64_t i = limit; i > 0; --i) {
        const auto& d = decoded[static_cast<std::size_t>(i - 1)];
        for (std::size_t k = 0; k < d.insn.operand_count; ++k) {
            const auto& operand = d.operands[k];
            if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                canonical_reg(operand.reg.value, x64) == want &&
                (operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
                return i - 1;
            }
        }
    }
    return -1;
}

} // namespace

void log_crash_xfer_context(const SyscallRunState& state, const std::uint64_t fault_rip,
                            const std::uint64_t fault_rsp)
{
    uc_engine* const uc = state.uc;
    if (uc == nullptr) {
        return;
    }
    const auto out = [](const std::string& line) {
        sheller::log::write(sheller::log::level::kWarning, "sheller run: crash-ctx: " + line);
    };
    const bool x64 = state.guest_mode == GuestMode::kX64;
    std::string reg_name_holder = x64 ? "rax" : "eax";
    const char* reg_name = reg_name_holder.c_str();
    // The block at fault time: mem-invalid snapshots it (dispatch emulation
    // moves last_block_address on); other fault paths fall back to it.
    const auto block = state.crash_xfer_source_block != 0 ? state.crash_xfer_source_block
                                                          : state.last_block_address;
    if (block == 0) {
        out("xfer: no recorded block (fault rip 0x" + std::format("{:x}", fault_rip) + ")");
        return;
    }

    // The return address the faulting transfer pushed, when it was a call:
    // an exact "call <reg>" whose end equals it is the transfer, no ambiguity.
    std::uint64_t ret_addr = 0;
    bool have_ret = false;
    if (x64) {
        have_ret = uc_mem_read(uc, fault_rsp, &ret_addr, sizeof ret_addr) == UC_ERR_OK;
    } else {
        std::uint32_t ret32 = 0;
        have_ret = uc_mem_read(uc, fault_rsp, &ret32, sizeof ret32) == UC_ERR_OK;
        ret_addr = ret32;
    }

    ZydisFormatter formatter{};
    ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL);

    // The execution sequence, newest first, straight from the ring - every
    // entry carries its real block extent, so a decode never reads past the
    // executed bytes. When the faulting block is not the ring's newest entry
    // (fault paths that bypass the mem-invalid snapshot), it leads the
    // sequence with an unknown extent and the window caps its decode.
    struct SequenceEntry {
        std::uint64_t va{};
        std::uint32_t extent{};
    };
    std::vector<SequenceEntry> sequence;
    sequence.reserve(state.crash_block_ring_count + 1);
    if (state.crash_block_ring_count != 0 &&
        state.crash_block_ring[(state.crash_block_ring_pos +
                                SyscallRunState::kCrashBlockRingCapacity - 1) %
                               SyscallRunState::kCrashBlockRingCapacity]
                .va != block) {
        sequence.push_back({block, 0});
    }
    for (std::size_t step = 1; step <= state.crash_block_ring_count; ++step) {
        const auto ring_pos =
            (state.crash_block_ring_pos + SyscallRunState::kCrashBlockRingCapacity - step) %
            SyscallRunState::kCrashBlockRingCapacity;
        const auto entry = state.crash_block_ring[ring_pos];
        if (entry.va != 0) {
            sequence.push_back({entry.va, entry.size});
        }
    }
    if (sequence.empty()) {
        sequence.push_back({block, 0});
    }

    DecodedBlock decoded{};
    const std::size_t decoded_count = decode_block(uc, sequence[0].va, sequence[0].extent, x64,
                                                   decoded, formatter);

    std::int64_t xfer_index = -1;
    bool xfer_matched = false;
    for (std::size_t i = 0; i < decoded_count; ++i) {
        if (!decoded[i].xfer_to_target_reg) {
            continue;
        }
        xfer_index = static_cast<std::int64_t>(i);
        if (have_ret && decoded[i].va + decoded[i].insn.length == ret_addr) {
            xfer_matched = true;
            break; // the exact transfer: its return address is on the stack
        }
    }

    const auto block_owner = module_at(state, block);
    if (xfer_index < 0) {
        out(std::format("xfer: no call/jmp on {} in block 0x{:x}{} window ({} insns decoded)",
                        reg_name, block, block_owner.empty() ? "" : " (" + block_owner + ")",
                        decoded_count));
    } else {
        const auto& xfer = decoded[static_cast<std::size_t>(xfer_index)];
        out(std::format("xfer: \"{}\" @0x{:x}{} in block 0x{:x} -> fault rip 0x{:x}{}",
                        xfer.text, xfer.va, module_at(state, xfer.va), block, fault_rip,
                        xfer_matched ? " (ret-addr match)" : ""));
    }

    // The provenance chain: hop by hop, from the transfer register back
    // through the register-move chain to the memory slot (or immediate) that
    // fed the wild pointer. Each hop is the most recent write to the current
    // register before the current position; positions walk newest-first
    // through the faulting block and then the block ring. A revisited block's
    // write is reported at its latest execution - the heuristic the ring's
    // capacity documents. For a rip-relative load the effective address is
    // static; other bases are reported symbolically (their crash-time values
    // no longer reflect the transfer's execution point).
    if (xfer_index >= 0) {
        // Two decode buffers alternate: the hop search only ever moves
        // backward within the current buffer, then forward one sequence slot.
        std::array<std::unique_ptr<DecodedBlock>, 2> buffers{std::make_unique<DecodedBlock>(),
                                                             std::make_unique<DecodedBlock>()};
        std::array<std::size_t, 2> buffer_counts{};
        int current = 0;
        std::size_t sequence_index = 0;
        // Decode the sequence slot into `current`, unless it already holds it.
        std::uint64_t decoded_va = ~std::uint64_t{0};
        const auto decode_at = [&](const std::size_t index) {
            if (decoded_va != sequence[index].va) {
                buffer_counts[current] = decode_block(uc, sequence[index].va,
                                                      sequence[index].extent, x64,
                                                      *buffers[current], formatter);
                decoded_va = sequence[index].va;
            }
        };
        // The faulting block: reuse the decode that found the transfer.
        for (std::size_t i = 0; i < decoded_count; ++i) {
            (*buffers[0])[i] = decoded[i];
        }
        buffer_counts[0] = decoded_count;
        decoded_va = sequence[0].va;

        ZydisRegister reg = x64 ? ZYDIS_REGISTER_RAX : ZYDIS_REGISTER_EAX;
        // The search window inside the current buffer: register writes below
        // this instruction index are older than the position.
        std::int64_t limit = xfer_index;
        constexpr int kMaxHops = 12;
        for (int hop = 0; hop < kMaxHops; ++hop) {
            decode_at(sequence_index);
            auto index = last_reg_write(*buffers[current], buffer_counts[current], limit, reg, x64);
            while (index < 0 && sequence_index + 1 < sequence.size()) {
                ++sequence_index;
                current = 1 - current;
                limit = -1; // the whole earlier block is older than the position
                decode_at(sequence_index);
                index = last_reg_write(*buffers[current], buffer_counts[current], limit, reg, x64);
            }
            if (index < 0) {
                out(std::format("{}<-: chain exhausted: no write to {} in the faulting block or "
                                "the {}-block ring",
                                reg_name, ZydisRegisterGetString(reg),
                                state.crash_block_ring_count));
                break;
            }
            limit = index;
            const auto& source = (*buffers[current])[static_cast<std::size_t>(index)];
            const auto position_note = sequence_index == 0 ? "" : " (block from the ring)";
            // Dataflow through the write: when the written register is also
            // read (ror/add/shl/...), the value flows THROUGH the transform -
            // keep following the same register and report the side operand
            // as a note. A write-only register (mov/lea/pop/...) hands the
            // chain to its source register or ends it at the memory slot or
            // immediate the value was loaded from.
            const ZydisDecodedOperand* write_op = nullptr;
            for (std::size_t k = 0; k < source.insn.operand_count; ++k) {
                const auto& operand = source.operands[k];
                if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    canonical_reg(operand.reg.value, x64) == canonical_reg(reg, x64) &&
                    (operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
                    write_op = &operand;
                    break;
                }
            }
            if (write_op != nullptr && (write_op->actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0) {
                std::string side;
                for (std::size_t k = 0; k < source.insn.operand_count; ++k) {
                    const auto& operand = source.operands[k];
                    if ((operand.actions & ZYDIS_OPERAND_ACTION_MASK_READ) == 0 ||
                        (operand.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                         canonical_reg(operand.reg.value, x64) == canonical_reg(reg, x64))) {
                        continue;
                    }
                    if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        side = std::format(" imm=0x{:x}",
                                           static_cast<std::uint64_t>(operand.imm.value.u));
                    } else if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                        if (operand.mem.base == ZYDIS_REGISTER_RIP) {
                            side = std::format(" [rip+0x{:x}] -> 0x{:x}", operand.mem.disp.value,
                                               source.va + source.insn.length +
                                                   operand.mem.disp.value);
                        } else {
                            side = std::format(" [{}+0x{:x}]",
                                               ZydisRegisterGetString(operand.mem.base),
                                               operand.mem.disp.value);
                        }
                    } else if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        side = std::format(" {}", ZydisRegisterGetString(operand.reg.value));
                    }
                    break;
                }
                out(std::format("{}~: \"{}\" @0x{}{}{} (flows through{})", reg_name, source.text,
                                source.va, module_at(state, source.va), position_note, side));
                continue; // same register, keep walking below this instruction
            }
            // The operand feeding the write: a read register to follow, else
            // the memory slot or immediate that ends the chain.
            const ZydisDecodedOperand* follow = nullptr;
            const ZydisDecodedOperand* origin = nullptr;
            for (std::size_t k = 0; k < source.insn.operand_count; ++k) {
                const auto& operand = source.operands[k];
                if ((operand.actions & ZYDIS_OPERAND_ACTION_MASK_READ) == 0) {
                    continue;
                }
                if (operand.type == ZYDIS_OPERAND_TYPE_REGISTER && follow == nullptr &&
                    canonical_reg(operand.reg.value, x64) != canonical_reg(reg, x64)) {
                    follow = &operand;
                } else if (operand.type == ZYDIS_OPERAND_TYPE_MEMORY && origin == nullptr) {
                    origin = &operand;
                } else if (operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && origin == nullptr) {
                    origin = &operand;
                }
            }
            out(std::format("{}<-: \"{}\" @0x{}{}{}", reg_name, source.text, source.va,
                            module_at(state, source.va), position_note));
            if (origin != nullptr) {
                std::string detail;
                std::uint64_t src_addr = 0;
                bool have_src = false;
                if (origin->type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    if (origin->mem.base == ZYDIS_REGISTER_RIP) {
                        src_addr = source.va + source.insn.length + origin->mem.disp.value;
                        have_src = true;
                        detail = std::format(" src=[rip+0x{:x}] -> 0x{:x}", origin->mem.disp.value,
                                             src_addr);
                    } else if (origin->mem.base == ZYDIS_REGISTER_NONE &&
                               origin->mem.index == ZYDIS_REGISTER_NONE) {
                        src_addr = static_cast<std::uint64_t>(origin->mem.disp.value);
                        have_src = true;
                        detail = std::format(" src=[0x{:x}]", src_addr);
                    } else {
                        detail = std::format(" src=[{}+{}0x{:x}] (base not recomputed at crash)",
                                             ZydisRegisterGetString(origin->mem.base),
                                             origin->mem.index == ZYDIS_REGISTER_NONE
                                                 ? ""
                                                 : std::format(
                                                       "{}*{}+",
                                                       ZydisRegisterGetString(origin->mem.index),
                                                       origin->mem.scale),
                                             origin->mem.disp.value);
                    }
                } else {
                    detail = std::format(" imm=0x{:x}",
                                         static_cast<std::uint64_t>(origin->imm.value.u));
                }
                out(std::format("src{}: {}", reg_name, detail));
                if (have_src && state.write_ledger != nullptr) {
                    if (const auto region = state.write_ledger->find_region(src_addr)) {
                        out(std::format(
                            "ledger: src 0x{:x} in region base=0x{:x} size=0x{:x} prot={:#x} "
                            "writable={}",
                            src_addr, region->base, region->size, region->protection,
                            region->writable ? 1 : 0));
                    } else {
                        out(std::format("ledger: src 0x{:x} untracked by the write ledger",
                                        src_addr));
                    }
                    std::uint64_t current_value = 0;
                    if (uc_mem_read(uc, src_addr, &current_value, sizeof current_value) ==
                        UC_ERR_OK) {
                        out(std::format("ledger: src 0x{:x} current qword = 0x{:x}", src_addr,
                                        current_value));
                    }
                }
                break; // the chain reached its origin
            }
            if (follow == nullptr) {
                out(std::format("src{}: no readable operand (pure register write ends the chain)",
                                reg_name));
                break;
            }
            reg = follow->reg.value;
            const auto follow_name = std::string(ZydisRegisterGetString(reg));
            out(std::format("follow: {} came from {}", reg_name, follow_name));
            reg_name_holder = follow_name;
            reg_name = reg_name_holder.c_str();
        }
    }

    // The ring itself, newest first, so the surrounding control flow is
    // visible next to the decoded transfer.
    {
        std::string line = std::format("ring: {} blocks, newest first:", state.crash_block_ring_count);
        const auto shown = state.crash_block_ring_count < 16 ? state.crash_block_ring_count : 16;
        for (std::size_t i = 0; i < shown; ++i) {
            const auto ring_pos =
                (state.crash_block_ring_pos + SyscallRunState::kCrashBlockRingCapacity - 1 - i) %
                SyscallRunState::kCrashBlockRingCapacity;
            const auto entry = state.crash_block_ring[ring_pos];
            line += std::format(" 0x{:x}+0x{:x}", entry.va, entry.size);
        }
        out(line);
    }

    // Stack words around rsp: the transfer's frame is still there.
    constexpr std::size_t kStackBytes = 16 * 8;
    std::array<std::uint8_t, kStackBytes> stack_bytes{};
    const std::size_t stack_avail = read_bytes_at(uc, fault_rsp, stack_bytes.data(),
                                                  stack_bytes.size());
    if (stack_avail >= (x64 ? 8 : 4)) {
        std::string line = std::format("stack: @rsp=0x{:x} qwords:", fault_rsp);
        for (std::size_t i = 0; i + 8 <= stack_avail; i += 8) {
            std::uint64_t word = 0;
            std::memcpy(&word, stack_bytes.data() + i, sizeof word);
            line += std::format(" 0x{:x}", word);
        }
        out(line);
    }

    // The executing thread's stack bounds straight from its TEB.
    if (state.teb_base != 0) {
        if (x64) {
            std::uint64_t stack_base = 0, stack_limit = 0;
            if (uc_mem_read(uc, state.teb_base + 0x08, &stack_base, sizeof stack_base) ==
                    UC_ERR_OK &&
                uc_mem_read(uc, state.teb_base + 0x10, &stack_limit, sizeof stack_limit) ==
                    UC_ERR_OK) {
                out(std::format("teb: StackBase=0x{:x} StackLimit=0x{:x} (teb 0x{:x})", stack_base,
                                stack_limit, state.teb_base));
            }
        } else {
            std::uint32_t stack_base = 0, stack_limit = 0;
            if (uc_mem_read(uc, state.teb_base + 0x04, &stack_base, sizeof stack_base) ==
                    UC_ERR_OK &&
                uc_mem_read(uc, state.teb_base + 0x08, &stack_limit, sizeof stack_limit) ==
                    UC_ERR_OK) {
                out(std::format("teb: StackBase=0x{:x} StackLimit=0x{:x} (teb 0x{:x})", stack_base,
                                stack_limit, state.teb_base));
            }
        }
    }
}

} // namespace sheller::engine
