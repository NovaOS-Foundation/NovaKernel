// Portes de la page trampoline : projetées dans les racines fantômes KPTI.
.pushsection .text.kpti,"ax"
.macro stub n
nova_fault_\n:
    endbr64
    .if (\n != 8) && (\n != 10) && (\n != 11) && (\n != 12) && (\n != 13) && (\n != 14) && (\n != 17) && (\n != 21)
        push 0
    .endif
    mov edi,\n
    jmp 1f
.endm
.irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    stub \n
.endr
1:  mov rsi,[rsp]
    mov rdx,[rsp+8]
    mov rcx,[rsp+16]
    // Origine Ring 3 : racine du processus (KPTI) puis pile du thread. Origine
    // noyau : chemin terminal, racine noyau imposée. Aucun retour.
    test cl,3
    jz 2f
    swapgs
    cmp qword ptr [rip+{kpti}],0
    je 3f
    mov rax,gs:[16]
    mov cr3,rax
3:  mov rsp,gs:[0]
    swapgs
    jmp 4f
2:  cmp qword ptr [rip+{kpti}],0
    je 4f
    mov rax,[rip+{kpti}+8]
    mov cr3,rax
4:  cld
    and rsp,-16
    call {handler}
.popsection
.pushsection .rodata.exceptions,"a"
.balign 8
.global nova_exception_entries
nova_exception_entries:
.irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    .quad nova_fault_\n
.endr
.popsection
