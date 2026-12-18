.pushsection .bss.syscall,"aw",@nobits
.balign 8
.global nova_fast,nova_iret
nova_fast: .skip 8
nova_iret: .skip 8
.popsection
// Portes de la page trampoline : projetées dans les racines fantômes KPTI.
// GS (après swapgs) : 0 pile du thread, 8 et 48 sauvegardes, 16 racine du
// processus, 24 racine fantôme Ring 3, 32 sommet de la pile trampoline.
.pushsection .text.kpti,"ax"
.global nova_syscall
.hidden nova_syscall
nova_syscall:
    endbr64
    swapgs
    mov gs:[8],rsp
    // KPTI : la pile du thread n'existe que dans la racine du processus.
    cmp qword ptr [rip+{kpti}],0
    je 2f
    mov rsp,gs:[16]
    mov cr3,rsp
2:  mov rsp,gs:[0]
    push 0x4b
    push qword ptr gs:[8]
    swapgs
    push r11
    push 0x53
    push rcx
    .irp r,r15,r14,r13,r12,r11,r10,r9,r8,rbp,rdi,rsi,rdx,rcx,rbx,rax
        push \r
    .endr
    .irp seg,ds,es,fs,gs
        mov ax,\seg
        push rax
    .endr
    lea rdi,[rsp+32]
    cld
    call {dispatch}
    .irp seg,gs,fs,es,ds
        pop rax
        mov \seg,ax
    .endr
    .irp r,rax,rbx,rcx,rdx,rsi,rdi,rbp,r8,r9,r10,r11,r12,r13,r14,r15
        pop \r
    .endr
    // Aucune IRQ entre la pile utilisateur et SYSRET (RFLAGS revient de R11).
    cli
    // Le cadre a été validé. Le chemin complet respecte notamment TF et DF.
    test qword ptr [rsp+16],0x500
    jnz 1f
    lock inc qword ptr [rip+nova_fast]
    mov rsp,[rsp+24]
    swapgs
    cmp qword ptr [rip+{kpti}],0
    je 3f
    mov gs:[8],rax
    mov rax,gs:[24]
    mov cr3,rax
    mov rax,gs:[8]
3:  swapgs
    sysretq
1:  lock inc qword ptr [rip+nova_iret]
    jmp nova_kpti_iret

// Sortie IRET commune. Vers Ring 3 : cadre recopié sur la pile trampoline du
// CPU, puis racine fantôme ; la pile du thread disparaît avec la racine.
.global nova_kpti_iret
.hidden nova_kpti_iret
nova_kpti_iret:
    test byte ptr [rsp+8],3
    jz 9f
    cli
    swapgs
    mov gs:[8],rax
    mov gs:[48],rbx
    mov rax,gs:[32]
    mov rbx,[rsp+32]
    mov [rax-8],rbx
    mov rbx,[rsp+24]
    mov [rax-16],rbx
    mov rbx,[rsp+16]
    mov [rax-24],rbx
    mov rbx,[rsp+8]
    mov [rax-32],rbx
    mov rbx,[rsp]
    mov [rax-40],rbx
    lea rsp,[rax-40]
    cmp qword ptr [rip+{kpti}],0
    je 8f
    mov rbx,gs:[24]
    mov cr3,rbx
8:  mov rbx,gs:[48]
    mov rax,gs:[8]
    swapgs
9:  iretq
.popsection
