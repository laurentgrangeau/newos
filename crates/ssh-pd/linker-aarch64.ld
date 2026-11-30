OUTPUT_FORMAT(elf64-littleaarch64)

ENTRY(_start)

PHDRS
{
    text    PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata  PT_LOAD FLAGS(4); /* PF_R */
    data    PT_LOAD FLAGS(6); /* PF_R | PF_W */
    dynamic PT_DYNAMIC;
    relro   PT_GNU_RELRO FLAGS(4); /* read-only once the loader has applied relocations */
}

SECTIONS
{
    /* PIE (ET_DYN) base 0x0 — kernel ELF loader applies randomized ASLR load_base + R_AARCH64_RELATIVE */
    . = 0x0000000000000000;

    .text : {
        *(.text .text.*)
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .rodata : {
        *(.rodata .rodata.*)
    } :rodata

    .rela.dyn : {
        *(.rela.dyn .rela.*)
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    /* Data that is only written while relocations are applied. It sits at the start of the
       writable segment, page-aligned at both ends, so the loader can make exactly these pages
       read-only afterwards without touching ordinary writable data. */
    .data.rel.ro : {
        *(.data.rel.ro .data.rel.ro.*)
    } :data :relro

    .got : {
        *(.got .got.*)
    } :data :relro

    .dynamic : {
        *(.dynamic)
    } :data :relro :dynamic

    /* Fills the rest of the last read-only-after-relocation page, so that page holds no
       ordinary writable data. The explicit byte keeps the section from being dropped. */
    .relro_padding : {
        BYTE(0)
        . = ALIGN(0x1000);
    } :data :relro

    .data : {
        *(.data .data.*)
    } :data

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
    }
}
