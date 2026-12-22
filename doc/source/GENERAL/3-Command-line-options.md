# Command-Line options

Ddisasm accepts the following options:

`--help`
:   produce help message

`--version`
:   display ddisasm version

`--ir arg`
:   GTIRB output file

`--json arg`
:   GTIRB json output file

`--asm arg`
:   ASM output file

`--debug`
:   generate GTIRB file with debugging information

`--debug-dir arg`
:   location to write CSV files for debugging

`--hints arg`
:   location of user-provided hints file

`--input-file arg`
:   File to disasemble

`--ignore-errors`
:   Return success even if there are disassembly errors.

`--riscv-tables-ignore-stray-symbols`
:   Do not end a RISC-V relative jump table at a mapping symbol (`$d`, `$x`) or at a symbol whose value lies outside its
    own section. By default every symbol ends a table. Clang leaves such symbols in tables; the entries behind them then
    stay numbers.

`--riscv-tables-trust-bounds`
:   Do not end a RISC-V relative jump table before the bound of its index, even if a symbol or another data reference
    points into it. By default both end a table. This is wrong if the program checks the index against more than the
    table holds: numbers behind the table are then taken for entries. Use it only for a program where DDisasm cuts a
    table short, and check the result. The two options do not depend on each other.

`--allow-ambiguous-data-pointers`
:   Guess where DDisasm otherwise stops with an error. In an ELF program, a data word without a relocation can be a pointer
    or a number that looks like one. A wrong guess changes the number when the program is laid out anew. With this option,
    DDisasm takes such a word for a pointer and prints a warning with the name of the object, the number of words and the
    first address. A word whose address is not a multiple of its size stays a number, also with a warning.
    `--ignore-errors` does not include this option.

    It is better to disassemble a PIE, or to link with `-Wl,--emit-relocs` and to keep the relocation tables. A static
    table (a REL or RELA section linked to SYMTAB) covers the section that its `sh_info` names: words in there that have
    no relocation stay numbers. Dynamic relocation tables do not count, and a table must be complete. Constructor and
    destructor arrays and the tables of the ELF format itself (dynamic, relocations, unwind data, PLT and GOT) never
    need this option.

    On AArch64 the option also accepts a low part whose base register receives both an ADRP page and another value, if no
    relocation says which one is meant, with the warning `Allowing ambiguous AArch64 page offsets`.

    On 64-bit RISC-V the option also accepts two kinds of AUIPC pairs that DDisasm cannot prove, each with a warning:

    - `Allowing unproved RISC-V legacy relocation`: the upper half of the address is also used in another way, for example
      as an argument of a call. That use can get a wrong value when the program is laid out anew.
    - `Guessing RISC-V outside-section data base`: an AUIPC and the ADDI right behind it form an address 1 to 2047 bytes
      past the end of the last section, if that section is zero-initialized data. DDisasm writes it as the start of the
      section plus an offset, so the layout inside the section must not change.

`--riscv-materialize-pages`
:   Relocate the page that a RISC-V AUIPC writes as a whole, unless DDisasm sees all uses of the page right behind the
    AUIPC. Without the option, DDisasm refuses a program that spills or copies such a page in a way that it cannot
    prove; with it, most of these programs can be rewritten. Use it only with a rewriter that appends the missing
    ADDI, such as Teapot: see [RISC-V: relocated pages instead of pairs](../DEVELOPMENT_DOCS/RiscvMaterializedPages.md).
    DDisasm prints a message for each page.

`--relocation-complete-data`
:   Promise that every pointer to code or data that can move has a relocation in the file. A word in ordinary data without
    a relocation then stays a number and is no error. DDisasm cannot check the promise; if it is wrong, the rewritten
    program uses old addresses. It is wrong for programs with addresses written as numbers (an integer converted to a
    pointer, together with a section at a fixed place) and for files that lost a part of their relocations. Linking with
    `--emit-relocs` is needed, but does not prove it.

    The option works for ELF programs with a fixed address (`ET_EXEC`) that have at least one static relocation table for
    a loaded section. It changes nothing for other files, for words with a relocation, and for the tables of the ELF
    format, such as `.got` and `.dynamic`.

`-K [ --keep-functions ] arg`
:   Print the given functions even if they are skipped by default (e.g. _start)

`--self-diagnose`
:   This option is useful for debugging. Use relocation information to emit a self diagnosis
    of the symbolization process. This option only works if the target
    binary contains complete relocation information. You can enable
    that in `ld` using the option `--emit-relocs`.

`-F [ --skip-function-analysis ]`
:   Skip additional analyses to compute more precise function boundaries.

`--with-souffle-relations`
:   Package facts/output relations into an AuxData table.

`--no-cfi-directives`
:   Do not produce cfi directives. Instead it produces symbolic expressions in .eh_frame
(this functionality is experimental and does not produce reliable results).

`-j [ --threads ]`
:   Number of cores to use.

`-n [ --no-analysis ]`
:   Do not perform disassembly. This option only parses/loads the binary object into GTIRB.

`-I [ --interpreter ] arg`
:   Execute the Souffle interpreter with the specified source directory.

`-L [ --library-dir ] arg`
:   Specify the search directory for the Souffle interpreter to locate functor libraries.

`--profile arg`
:   Generate Souffle profiling information in the specified directory.
