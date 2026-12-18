ENTRY(nova_start)

/* Exécutable indépendant de la position : Limine applique les relocations
   relatives et tire une adresse virtuelle aléatoire (KASLR). L’adresse
   ci-dessous n’est que la base de liaison, vérifiée par boot::kaslr. */
PHDRS {
    requests PT_LOAD FLAGS(6);
    text     PT_LOAD FLAGS(5);
    rodata   PT_LOAD FLAGS(4);
    data     PT_LOAD FLAGS(6);
    dynamic  PT_DYNAMIC FLAGS(6);
}

SECTIONS {
    . = 0xffffffff80000000;
    __image_start = .;
    .limine_requests : {
        KEEP(*(.limine_requests_start))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end))
    } :requests

    /* Portes KPTI en tête, sur des pages dédiées : seules projetées en Ring 3. */
    .text ALIGN(0x1000) : {
        __text_start = .;
        __kpti_debut = .;
        *(.text.kpti .text.kpti.*)
        . = ALIGN(0x1000);
        __kpti_fin = .;
        *(.text .text.*)
    } :text
    .rodata ALIGN(0x1000) : {
        __rodata_start = .;
        *(.rodata .rodata.*)
        /* Pointeurs relogés par Limine avant la projection : ils restent en lecture seule. */
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
    } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash : { *(.hash) } :rodata
    .rela.dyn : { *(.rela.dyn .rela.*) } :rodata
    /* ro_after_init (v0.25.2) : données écrites pendant l'amorçage seulement,
       scellées en lecture seule à la fin de Memory::init. Pages dédiées. */
    .data ALIGN(0x1000) : {
        __data_start = .;
        __ro_after_init_debut = .;
        KEEP(*(.data.ro_after_init .data.ro_after_init.*))
        . = ALIGN(0x1000);
        __ro_after_init_fin = .;
        *(.data .data.*)
    } :data
    .dynamic : { *(.dynamic) } :data :dynamic
    .bss : {
        *(.bss .bss.*) *(COMMON)
        /* Dans la section : symbole relatif, relogé avec l’image (KASLR). */
        . = ALIGN(0x1000);
        __image_end = .;
    } :data

    /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment) *(.interp) }
}
