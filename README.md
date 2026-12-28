Datalog Disassembly
===================

## This Fork

This is the disassembler of [Teapot](https://github.com/titech-caras/teapot/tree/multiarch), a fork of
[GrammaTech/ddisasm](https://github.com/GrammaTech/ddisasm). You need it to use Teapot or to disassemble RISC-V programs.
For anything else, use the original.

What it adds ([all differences](CHANGELOG.md#fork)):

- RISC-V: ELF programs for RV64GC and RV32GC.
- The registers and flags that are live at each instruction, in the
  [AuxData](doc/source/DEVELOPMENT_DOCS/AuxData.md#liveregistersets) of the GTIRB file.
- More kinds of addresses and relocations on x86-64 and AArch64.
- An error instead of a guess when a number in the data of a fixed-address program could be a pointer. Link such a program
  with `-Wl,--emit-relocs`, or read about
  [`--allow-ambiguous-data-pointers`](doc/source/GENERAL/3-Command-line-options.md).
- Capstone 6 instead of Capstone 5.

Use the branch `main`. It is tested with ELF programs for x86-64, AArch64 and RISC-V. The code for ARM32 and MIPS32
compiles with Capstone 6, but is not tested; use the original for these.

Teapot's Docker image contains this fork with the matching versions of GTIRB, gtirb-pprinter and gtirb-rewriting. The
build compiles them from source, which takes a while:

```bash
git clone -b multiarch https://github.com/titech-caras/teapot
cd teapot
docker build -t teapot-eval .
```

To build without Docker, follow Teapot's [Dockerfile](https://github.com/titech-caras/teapot/blob/multiarch/Dockerfile): it
names the version and the patches of every dependency. The images, packages and the `Dockerfile` of the original, which
other parts of this documentation mention, do not contain this fork.

## Overview

DDisasm is a *fast* disassembler which is *accurate* enough for the
resulting assembly code to be reassembled.  DDisasm is implemented
using the datalog ([souffle](https://github.com/souffle-lang/souffle))
declarative logic programming language to compile disassembly rules
and heuristics.  The disassembler first parses ELF/PE file information
and decodes a superset of possible instructions to create an initial
set of datalog facts.  These facts are analyzed to identify *code
location*, *symbolization*, and *function boundaries*.  The results of
this analysis, a refined set of datalog facts, are then translated to
the [GTIRB](https://github.com/grammatech/gtirb) intermediate
representation for binary analysis and reverse engineering.  The
[GTIRB pretty printer](https://github.com/grammatech/gtirb-pprinter)
may then be used to pretty print the GTIRB to reassemblable assembly
code.

## Binary Support

Binary formats:

 - ELF (Linux)
 - PE  (Windows)

Instruction Set Architectures (ISAs):

-  x86_32
-  x86_64
-  ARM32
-  ARM64
-  MIPS32
-  RISCV32
-  RISCV64

On RISC-V, DDisasm warns about each address that it cannot resolve and lists it in the AuxData table
[`riscvUnresolvedPcrelReferences`](doc/source/DEVELOPMENT_DOCS/AuxData.md#riscvunresolvedpcrelreferences).
Do not move the code of a program while this table has entries.

## Getting Started

Ddisasm can be used to disassemble a binary into the [GTIRB](https://github.com/grammatech/gtirb) representation.
We can try it with one of the examples included in the repository.

First, start a container of the image [built above](#this-fork) in a clone of this repository:
```bash
docker run -v $PWD/examples:/examples -it teapot-eval
```

Within the Docker container, let us build one of the examples:

```bash
cd /examples/ex1
gcc ex.c -o ex
```

Now we can proceed to disassemble the binary:

```bash
ddisasm ex --ir ex.gtirb
```

Once you have the GTIRB representation, you can make programmatic changes to the
binary using [GTIRB](https://github.com/grammatech/gtirb) or [gtirb-rewriting](https://github.com/grammatech/gtirb-rewriting).

Then, you can use [gtirb-pprinter](https://github.com/grammatech/gtirb-pprinter) (included in the Docker image) to produce
a new version of the binary:

```
gtirb-pprinter ex.gtirb -b ex_rewritten
```

Internally, `gtirb-pprinter` will generate an assembly file and invoke the compiler/assembler (e.g. gcc)
to produce a new binary. `gtirb-pprinter` will take care or generating all the necessary command line
options to generate a new binary, including compilation options, library dependencies, or version linker scripts.

You can also use `gtirb-pprinter` to generate an assembly listing for manual modification:
```bash
gtirb-pprinter ex.gtirb --asm ex.s
```

This assembly listing can then be manually recompiled:
```bash
gcc -nostartfiles ex.s -o ex_rewritten
```

The image has cross compilers for AArch64 and RISC-V. For their programs, name the compiler with `--use-gcc`:
```bash
riscv64-linux-gnu-gcc ex.c -o ex
ddisasm ex --ir ex.gtirb
gtirb-pprinter ex.gtirb -b ex_rewritten --use-gcc riscv64-linux-gnu-gcc
qemu-riscv64 -L /usr/riscv64-linux-gnu ./ex_rewritten
```

Please take a look at our [documentation](https://grammatech.github.io/ddisasm/) for additional information.

## [Documentation](https://grammatech.github.io/ddisasm/)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md)

## External Contributors

 * Programming Language Group, The University of Sydney: Initial support for ARM64.
 * Github user gogo2464: Documentation refactoring.

## Cite

1. [Datalog Disassembly](https://www.usenix.org/conference/usenixsecurity20/presentation/flores-montoya)

```
@inproceedings {flores-montoya2020,
    author = {Antonio Flores-Montoya and Eric Schulte},
    title = {Datalog Disassembly},
    booktitle = {29th USENIX Security Symposium (USENIX Security 20)},
    year = {2020},
    isbn = {978-1-939133-17-5},
    pages = {1075--1092},
    url = {https://www.usenix.org/conference/usenixsecurity20/presentation/flores-montoya},
    publisher = {USENIX Association},
    month = aug,
}
```

2. [GTIRB](https://arxiv.org/abs/1907.02859)

```
@misc{schulte2020gtirb,
    title={GTIRB: Intermediate Representation for Binaries},
    author={Eric Schulte and Jonathan Dorn and Antonio Flores-Montoya and Aaron Ballman and Tom Johnson},
    year={2020},
    eprint={1907.02859},
    archivePrefix={arXiv},
    primaryClass={cs.PL}
}
```

3. [Ddisasm WIS](https://ieeexplore.ieee.org/document/11023516)
```
@INPROCEEDINGS{11023516,
  author={Flores-Montoya, Antonio and Lim, Junghee and Seitz, Adam and Sood, Akshay and Raff, Edward and Holt, James},
  booktitle={2025 IEEE Symposium on Security and Privacy (SP)},
  title={Disassembly as Weighted Interval Scheduling with Learned Weights},
  year={2025},
  volume={},
  number={},
  pages={3033-3050},
  keywords={Measurement;Privacy;Accuracy;Heuristic algorithms;Reverse engineering;Binary codes;Benchmark testing;Scheduling;Inference algorithms;Security;disassembly;reverse engineering;learning;binary analysis},
  doi={10.1109/SP61157.2025.00192}}
```
