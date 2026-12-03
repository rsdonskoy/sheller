; x86 real-service-stub shellcode: walk PEB32->Ldr->InMemoryOrderModuleList
; to find ntdll.dll (BaseDllName UTF-16 match), resolve
; NtQueryInformationProcess and NtTerminateProcess through its export
; directory, then call NtQueryInformationProcess through the REAL wow64
; stub - the transition rides the seeded int-2E stub page (capture-route
; wow64 gate dispatch), not a raw int. A nonzero status diverts to a
; distinctive spin (the run then fails not-terminated); status 0
; terminates through the real NtTerminateProcess stub (exit 0x1234).
;
; SysWOW64 shapes: fs:[30h] PEB, PEB+0Ch Ldr, Ldr+14h InMemoryOrderModuleList;
; node = InMemoryOrderLinks, entry = node-8, DllBase = node+10h,
; BaseDllName.Length = node+24h, BaseDllName.Buffer = node+28h.
; Every address reference is register-relative (EIP anchor via call/pop):
; the blob runs wherever the PE32 wrapper maps it.
BITS 32
org 0

start:
    cld
    push ebp
    mov ebp, esp
    sub esp, 0x60
    mov dword [ebp - 3Ch], 0xDEAD0002 ; status: unproven until answered

    ; locate ntdll.dll: InMemoryOrderModuleList walk with a UTF-16
    ; "ntdll" prefix match on BaseDllName.
    mov eax, [fs:30h]        ; PEB32
    mov ecx, [eax + 0Ch]     ; PEB_LDR_DATA32
    lea ebx, [ecx + 14h]     ; InMemoryOrderModuleList head
    mov esi, [ebx]           ; first node
.walk:
    cmp esi, ebx
    je .fail
    mov eax, [esi + 10h]     ; DllBase
    test eax, eax
    jz .next
    movzx edx, word [eax]
    cmp edx, 5A4Dh           ; 'MZ'
    jne .next
    movzx edx, word [esi + 24h] ; BaseDllName.Length
    cmp edx, 10              ; 5 chars x 2 bytes
    jb .next
    mov eax, [esi + 28h]     ; BaseDllName.Buffer
    cmp word [eax + 0], 006Eh ; 'n'
    jne .next
    cmp word [eax + 2], 0074h ; 't'
    jne .next
    cmp word [eax + 4], 0064h ; 'd'
    jne .next
    cmp word [eax + 6], 006Ch ; 'l'
    jne .next
    cmp word [eax + 8], 006Ch ; 'l'
    jne .next
    mov ebx, [esi + 10h]     ; ntdll DllBase
    jmp .found
.next:
    mov esi, [esi]
    jmp .walk
.fail:
    mov dword [ebp - 3Ch], 0xDEAD0001 ; ntdll not found
.spin2:
    jmp .spin2

.found:
    ; EIP anchor for the embedded name strings.
    call .ip
.ip:
    pop esi                  ; runtime VA of .ip

    mov [ebp - 20h], ebx     ; resolve: ntdll base
    lea eax, [esi + (qip_name - .ip)]
    mov [ebp - 24h], eax     ; resolve: name
    mov dword [ebp - 28h], qip_len
    call .resolve
    mov eax, [ebp - 2Ch]
    test eax, eax
    jz .fail
    mov edi, eax             ; NtQueryInformationProcess stub

    lea eax, [esi + (term_name - .ip)]
    mov [ebp - 24h], eax
    mov dword [ebp - 28h], term_len
    call .resolve
    mov eax, [ebp - 2Ch]
    test eax, eax
    jz .fail
    mov dword [ebp - 50h], eax ; NtTerminateProcess stub

    ; NtQueryInformationProcess(-1, 0, buf, 0x10, &retlen) through the
    ; real wow64 stub: stdcall, args pushed right-to-left; the stub sets
    ; eax to its own number and the seeded transition answers it.
    lea eax, [ebp - 48h]
    push eax                 ; arg5: ReturnLength pointer
    push 10h                 ; arg4: Length
    lea eax, [ebp - 40h]
    push eax                 ; arg3: Information buffer
    push 0                   ; arg2: InformationClass
    push 0FFFFFFFFh          ; arg1: ProcessHandle = current
    call edi
    mov [ebp - 4Ch], eax
    cmp dword [ebp - 4Ch], 0
    jne .bad_status

    ; NtTerminateProcess(-1, 0x1234) through its real stub.
    push 1234h               ; arg2: ExitStatus
    push 0FFFFFFFFh          ; arg1: ProcessHandle
    call dword [ebp - 50h]
.spin:
    jmp .spin

.bad_status:
    mov dword [ebp - 4Ch], 0xDEAD0003 ; query answered nonzero
.spin3:
    jmp .spin3

; resolve: [ebp-20h] = module base, [ebp-24h] = name (runtime VA),
; [ebp-28h] = name length. Returns the export's function VA in
; [ebp-2Ch] (0 when absent). Forwarders and undecodable entries are
; skipped individually - one corrupted entry cannot poison its
; neighbours. Clobbers only pushad-saveable registers.
.resolve:
    pushad
    mov ebx, [ebp - 20h]
    mov esi, [ebp - 24h]
    mov ecx, [ebp - 28h]
    mov dword [ebp - 2Ch], 0
    mov eax, [ebx + 3Ch]        ; e_lfanew
    mov edx, [ebx + eax + 78h]  ; PE32 data directory [0]: export RVA
    or edx, edx
    jz .r_done
    lea edx, [ebx + edx]        ; export directory VA
    mov eax, [edx + 18h]        ; NumberOfNames
    or eax, eax
    jz .r_done
    mov edi, [edx + 20h]        ; AddressOfNames RVA
    lea edi, [ebx + edi]        ; names VA
    mov dword [ebp - 30h], 0    ; index = 0
.name_loop:
    mov eax, [ebp - 30h]        ; index
    cmp eax, [edx + 18h]        ; vs NumberOfNames
    jae .r_done
    mov esi, [edi + eax * 4]    ; name RVA
    lea esi, [ebx + esi]        ; candidate name VA
    push edi                    ; names VA
    push eax                    ; index
    mov edi, [ebp - 24h]        ; target name
    mov ecx, [ebp - 28h]        ; length
    rep cmpsb                   ; candidate vs target
    pop eax                     ; index
    pop edi                     ; names VA
    mov esi, [ebp - 24h]        ; restore target pointer
    jne .next_name
    ; match: ordinal = AddressOfNameOrdinals[index]
    mov ecx, [edx + 24h]        ; AddressOfNameOrdinals RVA
    lea ecx, [ebx + ecx]        ; ordinals VA
    movzx ecx, word [ecx + eax * 2]
    mov edi, [edx + 1Ch]        ; AddressOfFunctions RVA
    lea edi, [ebx + edi]        ; functions VA
    mov eax, [edi + ecx * 4]    ; function RVA
    lea eax, [ebx + eax]        ; function VA (the wow64 stub)
    mov [ebp - 2Ch], eax
    jmp .r_done
.next_name:
    mov eax, [ebp - 30h]        ; index
    inc eax
    mov [ebp - 30h], eax
    jmp .name_loop
.r_done:
    popad
    ret

qip_name:
    db "NtQueryInformationProcess"
qip_len equ $ - qip_name
term_name:
    db "NtTerminateProcess"
term_len equ $ - term_name
