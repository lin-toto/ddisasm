//===- Disassembler.cpp -----------------------------------------*- C++ -*-===//
//
//  Copyright (C) 2019-2023 GrammaTech, Inc.
//
//  This code is licensed under the GNU Affero General Public License
//  as published by the Free Software Foundation, either version 3 of
//  the License, or (at your option) any later version. See the
//  LICENSE.txt file in the project root for license terms or visit
//  https://www.gnu.org/licenses/agpl.txt.
//
//  This program is distributed in the hope that it will be useful,
//  but WITHOUT ANY WARRANTY; without even the implied warranty of
//  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
//  GNU Affero General Public License for more details.
//
//  This project is sponsored by the Office of Naval Research, One Liberty
//  Center, 875 N. Randolph Street, Arlington, VA 22203 under contract #
//  N68335-17-C-0700.  The content of the information does not necessarily
//  reflect the position or policy of the Government and no official
//  endorsement should be inferred.
//
//===----------------------------------------------------------------------===//

#include "Disassembler.h"
#include "Arm64PageReferences.h"

#include <boost/uuid/uuid_generators.hpp>
#include <iterator>
#include <regex>

#include "../AuxDataSchema.h"
#include "../gtirb-decoder/Relations.h"

using ImmOp = int64_t;
using IndirectOp = relations::IndirectOp;

souffle::tuple &operator>>(souffle::tuple &t, gtirb::Addr &ea)
{
    uint64_t x;
    t >> x;
    ea = gtirb::Addr(x);
    return t;
}

souffle::tuple &operator>>(souffle::tuple &t, uint8_t &byte)
{
    int64_t x;
    t >> x;
    assert(x >= 0);
    assert(x < 256);
    byte = static_cast<uint8_t>(x);
    return t;
}

struct DecodedInstruction
{
    std::map<uint64_t, std::variant<ImmOp, IndirectOp>> Operands;
    uint64_t immediateOffset;
    uint64_t displacementOffset;
};

std::map<gtirb::Addr, DecodedInstruction> recoverInstructions(souffle::SouffleProgram &Program,
                                                              std::set<gtirb::Addr> &Code)
{
    std::map<uint64_t, ImmOp> Immediates;
    for(auto &Output : *Program.getRelation("op_immediate"))
    {
        uint64_t OperandCode, Size;
        ImmOp Immediate;
        Output >> OperandCode >> Immediate >> Size;
        Immediates[OperandCode] = Immediate;
    };
    std::map<uint64_t, IndirectOp> Indirects;
    for(auto &Output : *Program.getRelation("op_indirect"))
    {
        uint64_t OperandCode, Size;
        IndirectOp Indirect;
        Output >> OperandCode >> Indirect.Reg1 >> Indirect.Reg2 >> Indirect.Reg3 >> Indirect.Mult
            >> Indirect.Disp >> Size;
        Indirects[OperandCode] = Indirect;
    };

    std::map<gtirb::Addr, DecodedInstruction> Insns;
    for(auto &Output : *Program.getRelation("instruction"))
    {
        gtirb::Addr EA;
        Output >> EA;

        // Don't bother recovering instructions that aren't considered code.
        if(Code.count(EA) == 0)
        {
            continue;
        }

        DecodedInstruction Insn;
        uint64_t Size;
        std::string Prefix, Opcode;
        Output >> Size >> Prefix >> Opcode;

        for(size_t i = 1; i <= 4; i++)
        {
            uint64_t OperandIndex;
            Output >> OperandIndex;
            auto FoundImmediate = Immediates.find(OperandIndex);
            if(FoundImmediate != Immediates.end())
                Insn.Operands[i] = FoundImmediate->second;
            else
            {
                auto FoundIndirect = Indirects.find(OperandIndex);
                if(FoundIndirect != Indirects.end())
                    Insn.Operands[i] = FoundIndirect->second;
            }
        }
        Output >> Insn.immediateOffset >> Insn.displacementOffset;
        Insns[EA] = Insn;
    }
    return Insns;
}

struct CodeInBlock
{
    CodeInBlock(souffle::tuple &tuple)
    {
        assert(tuple.size() == 2);
        tuple >> EA >> BlockAddress;
    };

    gtirb::Addr EA{0};
    gtirb::Addr BlockAddress{0};
};

struct BlockInformation
{
    BlockInformation(gtirb::Addr ea) : EA(ea)
    {
    }

    BlockInformation(souffle::tuple &tuple)
    {
        assert(tuple.size() == 4);
        tuple >> EA >> size;
    };

    gtirb::Addr EA{0};
    uint64_t size{0};
};

template <typename T>
using VectorByEA = boost::multi_index_container<
    T, boost::multi_index::indexed_by<boost::multi_index::ordered_non_unique<
           boost::multi_index::member<T, decltype(T::EA), &T::EA>>>>;

struct SymbolicExpr
{
    SymbolicExpr(gtirb::Addr ea) : EA(ea)
    {
    }

    SymbolicExpr(souffle::tuple &tuple)
    {
        assert(tuple.size() == 4);
        tuple >> EA >> Size >> Symbol >> Addend;
    };

    gtirb::Addr EA{0};
    uint64_t Size{0};
    std::string Symbol;
    int64_t Addend{0};
};

struct SymExprSymbolMinusSymbol
{
    SymExprSymbolMinusSymbol(gtirb::Addr ea) : EA(ea)
    {
    }

    SymExprSymbolMinusSymbol(souffle::tuple &tuple)
    {
        assert(tuple.size() == 6);

        tuple >> EA >> Size >> Symbol1 >> Symbol2 >> Scale >> Offset;
    };

    gtirb::Addr EA{0};
    uint64_t Size;
    std::string Symbol1;
    std::string Symbol2;
    uint64_t Scale;
    int64_t Offset;
};

struct SymbolicExprSymbolAddress
{
    explicit SymbolicExprSymbolAddress(souffle::tuple &Tuple)
    {
        assert(Tuple.size() == 4);
        Tuple >> EA >> Index >> Symbol >> Target;
    }

    gtirb::Addr EA{0};
    uint64_t Index{0};
    std::string Symbol;
    gtirb::Addr Target{0};
};

struct SymbolicExprAttribute
{
    explicit SymbolicExprAttribute(gtirb::Addr A) : EA(A)
    {
    }
    explicit SymbolicExprAttribute(souffle::tuple &T)
    {
        assert(T.size() == 2);
        T >> EA >> Type;
    }
    gtirb::Addr EA{0};
    std::string Type{"NONE"};
};

struct StringDataObject
{
    StringDataObject(gtirb::Addr A) : EA(A)
    {
    }

    StringDataObject(souffle::tuple &T)
    {
        assert(T.size() == 3);
        T >> EA >> End >> Encoding;
    };

    gtirb::Addr EA{0};
    gtirb::Addr End{0};
    std::string Encoding{"NONE"};
};

struct SymbolSpecialType
{
    SymbolSpecialType(gtirb::Addr ea) : EA(ea)
    {
    }

    SymbolSpecialType(souffle::tuple &tuple)
    {
        assert(tuple.size() == 2);

        tuple >> EA >> Type;
    };

    gtirb::Addr EA{0};
    std::string Type;
};

struct Alignment
{
    explicit Alignment(gtirb::Addr A) : EA(A)
    {
    }
    explicit Alignment(souffle::tuple &T)
    {
        assert(T.size() == 2);
        T >> EA >> Num;
    }
    gtirb::Addr EA{0};
    uint64_t Num{0};
};

struct SymbolicInfo
{
    VectorByEA<SymbolicExpr> SymbolicExprs;
    VectorByEA<SymExprSymbolMinusSymbol> SymbolMinusSymbolSymbolicExprs;
    VectorByEA<SymbolicExprAttribute> SymbolicExprAttributes;
    VectorByEA<SymbolicExprSymbolAddress> SymbolAddresses;
};

template <typename Container, typename Elem = typename Container::value_type>
Container convertSortedRelation(const std::string &relation, souffle::SouffleProgram &Program)
{
    Container result;
    for(auto &output : *Program.getRelation(relation))
    {
        Elem elem(output);
        result.insert(elem);
    }
    return result;
}

template <>
std::set<gtirb::Addr> convertSortedRelation<std::set<gtirb::Addr>>(const std::string &relation,
                                                                   souffle::SouffleProgram &Program)
{
    std::set<gtirb::Addr> result;
    for(auto &output : *Program.getRelation(relation))
    {
        result.insert(gtirb::Addr(output[0]));
    };
    return result;
}

std::string stripSymbolVersion(const std::string Name)
{
    if(size_t I = Name.find('@'); I != std::string::npos)
    {
        return Name.substr(0, I);
    }
    return Name;
}

void removeEntryPoint(gtirb::Module &Module)
{
    // Remove initial entry point.
    // ElfReader and PeReader create a code block with zero size to set the entrypoint.
    // It's no longer needed; we connect it to a real code block once it's created.
    if(gtirb::CodeBlock *Block = Module.getEntryPoint())
    {
        Block->getByteInterval()->removeBlock(Block);
    }
    Module.setEntryPoint(nullptr);
}

void removeSectionSymbols(gtirb::Context &Context, gtirb::Module &Module)
{
    auto *SymbolInfo = Module.getAuxData<gtirb::schema::ElfSymbolInfo>();
    auto *SymbolTabIdxInfo = Module.getAuxData<gtirb::schema::ElfSymbolTabIdxInfo>();
    if(!SymbolInfo)
    {
        return;
    }
    std::vector<gtirb::UUID> Remove;
    for(const auto &[Uuid, Info] : *SymbolInfo)
    {
        if(std::get<1>(Info) == "SECTION")
        {
            Remove.push_back(Uuid);
        }
    }
    for(const auto Uuid : Remove)
    {
        gtirb::Node *N = gtirb::Node::getByUUID(Context, Uuid);
        if(auto *Symbol = gtirb::dyn_cast_or_null<gtirb::Symbol>(N))
        {
            Module.removeSymbol(Symbol);
            SymbolInfo->erase(Uuid);
        }

        // Remove auxdata that refer to the symbol.
        if(SymbolTabIdxInfo)
        {
            SymbolTabIdxInfo->erase(Uuid);
        }
    }
}

void removeSymbolVersionsFromNames(gtirb::Module &Module)
{
    if(Module.getFileFormat() != gtirb::FileFormat::ELF)
    {
        return;
    }
    std::vector<std::tuple<gtirb::Symbol *, std::string>> Versioned;
    for(auto &Symbol : Module.symbols())
    {
        const std::string &Name = Symbol.getName();
        if(size_t I = Name.find('@'); I != std::string::npos)
        {
            Versioned.push_back({&Symbol, Name.substr(0, I)});
        }
    }
    for(auto [Symbol, Name] : Versioned)
    {
        Symbol->setName(Name);
    }
}

// Names are not identities for local symbols. In particular, inference can
// recover the same CRT function name at more than one address.
gtirb::Symbol *findSymbol(gtirb::Module &Module, gtirb::Addr EA, std::string Name);

void buildInferredSymbols(gtirb::Context &Context, gtirb::Module &Module,
                          souffle::SouffleProgram &Program)
{
    auto *SymbolInfo = Module.getAuxData<gtirb::schema::ElfSymbolInfo>();
    auto *SymbolTabIdxInfo = Module.getAuxData<gtirb::schema::ElfSymbolTabIdxInfo>();
    for(auto &T : *Program.getRelation("inferred_symbol"))
    {
        gtirb::Addr Addr;
        std::string Name;
        std::string Scope, Visibility, Type;
        T >> Addr >> Name >> Scope >> Visibility >> Type;
        if(!findSymbol(Module, Addr, Name))
        {
            gtirb::Symbol *Symbol = Module.addSymbol(Context, Addr, Name);
            if(SymbolInfo)
            {
                auxdata::ElfSymbolInfo Info = {0, Type, Scope, Visibility, 0};
                SymbolInfo->insert({Symbol->getUUID(), Info});
            }
            if(SymbolTabIdxInfo)
            {
                auxdata::ElfSymbolTabIdxInfo TabIdx =
                    std::vector<std::tuple<std::string, uint64_t>>();
                SymbolTabIdxInfo->insert({Symbol->getUUID(), TabIdx});
            }
        }
    }
    // Rename ARM mapping symbols.
    std::vector<gtirb::Symbol *> MappingSymbols;
    for(auto &Symbol : Module.symbols())
    {
        std::string Name = Symbol.getName();
        if(Name == "$a" || Name == "$d" || Name.substr(0, 2) == "$t" || Name == "$x")
        {
            MappingSymbols.push_back(&Symbol);
        }
    }
    for(auto *Symbol : MappingSymbols)
    {
        Module.removeSymbol(Symbol);
        SymbolInfo->erase(Symbol->getUUID());

        // Remove auxdata that refer to the symbol.
        if(SymbolTabIdxInfo)
        {
            SymbolTabIdxInfo->erase(Symbol->getUUID());
        }
    }
}

// Auxiliary function to get a symbol with an address and name.
gtirb::Symbol *findSymbol(gtirb::Module &module, gtirb::Addr Ea, std::string Name)
{
    auto Found = module.findSymbols(Ea);
    for(gtirb::Symbol &Symbol : Found)
    {
        if(Symbol.getName() == Name)
            return &Symbol;
    }
    return nullptr;
}

// Auxiliary function to get the first symbol with a given name.
// The function will exit with an error if no such symbol exists. GOT forwarding
// prefers global/weak definitions, but a unique, explicitly local symbol is
// also unambiguous (for example the linker-defined _DYNAMIC).
gtirb::Symbol *findFirstSymbol(gtirb::Module &Module, std::string Name, bool findGlobal = false)
{
    auto Found = Module.findSymbols(Name);
    if(Found.begin() == Found.end())
    {
        std::cerr << "Missing symbol: " << Name << std::endl;
        exit(1);
    }
    if(findGlobal)
    {
        auto *SymbolInfo = Module.getAuxData<gtirb::schema::ElfSymbolInfo>();
        if(SymbolInfo)
        {
            for(gtirb::Symbol &Symbol : Found)
            {
                auto SymbolInfoIt = SymbolInfo->find(Symbol.getUUID());
                if(SymbolInfoIt != SymbolInfo->end())
                {
                    std::string Binding = std::get<2>(SymbolInfoIt->second);
                    if(Binding == "GLOBAL" || Binding == "WEAK")
                    {
                        return &Symbol;
                    }
                }
            }
            if(std::next(Found.begin()) == Found.end())
            {
                auto Info = SymbolInfo->find(Found.begin()->getUUID());
                if(Info != SymbolInfo->end() && std::get<2>(Info->second) == "LOCAL")
                    return &*Found.begin();
            }
        }
        std::cerr << "WARNING: Could not find GLOBAL/WEAK symbol for " << Name << std::endl;
    }
    return &*Found.begin();
}

// Preserve a selected target address rather than choosing an arbitrary local
// definition with the same name. Name-only expressions (e.g. imports) retain
// their previous resolution. A missing or contradictory address is an error,
// never permission to silently fall back to a different definition.
gtirb::Symbol *findExpressionSymbol(
    gtirb::Module &Module, const VectorByEA<SymbolicExprSymbolAddress> &Addresses,
    gtirb::Addr EA, uint64_t Index, const std::string &Name)
{
    std::optional<gtirb::Addr> Target;
    const auto [Begin, End] = Addresses.equal_range(EA);
    for(auto It = Begin; It != End; ++It)
    {
        if(It->Index != Index || It->Symbol != Name)
            continue;
        if(Target && *Target != It->Target)
        {
            std::cerr << "Conflicting target addresses for symbol " << Name
                      << " in expression at " << EA << std::endl;
            exit(1);
        }
        Target = It->Target;
    }
    if(!Target)
        return findFirstSymbol(Module, Name);
    if(auto *Symbol = findSymbol(Module, *Target, Name))
        return Symbol;

    // COPY relocations and linker-defined ABI symbols were deliberately
    // renamed by buildSymbolForwarding. The Datalog identity still names the
    // original (address, name), while its public symbol is now address-less.
    // Follow only that exact address's explicit forwarding edge: falling back
    // to a name alone would reintroduce ambiguous local-symbol resolution.
    if(auto *Forwarding = Module.getAuxData<gtirb::schema::SymbolForwarding>())
    {
        for(auto &Source : Module.findSymbols(*Target))
        {
            auto Forward = Forwarding->find(Source.getUUID());
            if(Forward == Forwarding->end())
                continue;
            for(auto &Destination : Module.findSymbols(Name))
            {
                if(Destination.getUUID() == Forward->second)
                    return &Destination;
            }
        }
    }
    std::cerr << "Missing symbol " << Name << " at " << *Target
              << " in expression at " << EA << std::endl;
    exit(1);
}

// Build a first version of the SymbolForwarding table with copy relocations and
// other ABI-specific artifacts that may be duplicated or reintroduced during
// reassembly.
void buildSymbolForwarding(gtirb::Context &Context, gtirb::Module &Module,
                           souffle::SouffleProgram &Program)
{
    std::map<gtirb::UUID, gtirb::UUID> SymbolForwarding;

    auto *SymbolInfo = Module.getAuxData<gtirb::schema::ElfSymbolInfo>();
    auto *SymbolVersions = Module.getAuxData<gtirb::provisional_schema::ElfSymbolVersions>();
    gtirb::provisional_schema::ElfSymbolVersionsEntries &SymVerEntries =
        std::get<2>(*SymbolVersions);

    for(auto &T : *Program.getRelation("copy_relocated_symbol"))
    {
        gtirb::Addr EA;
        std::string Name;
        T >> EA >> Name;

        gtirb::Symbol *CopySymbol = findSymbol(Module, EA, Name);
        if(CopySymbol)
        {
            gtirb::Symbol *RealSymbol = Module.addSymbol(Context, Name);
            RealSymbol->setReferent(Module.addProxyBlock(Context));
            Name = stripSymbolVersion(Name);
            CopySymbol->setName(Name + "_copy");
            SymbolForwarding[CopySymbol->getUUID()] = RealSymbol->getUUID();

            auto CopySymbolInfoIt = SymbolInfo->find(CopySymbol->getUUID());
            if(CopySymbolInfoIt != SymbolInfo->end())
            {
                SymbolInfo->insert({RealSymbol->getUUID(), CopySymbolInfoIt->second});
            }

            // If the copy symbol is versioned, move the version to the real
            // symbol.
            auto MapNode = SymVerEntries.extract(CopySymbol->getUUID());
            if(!MapNode.empty())
            {
                MapNode.key() = RealSymbol->getUUID();
                SymVerEntries.insert(std::move(MapNode));
            }
        }
    }

    for(auto &T : *Program.getRelation("abi_intrinsic"))
    {
        gtirb::Addr EA;
        std::string Name;
        T >> EA >> Name;

        gtirb::Symbol *Symbol = findSymbol(Module, EA, Name);
        if(Symbol)
        {
            gtirb::Symbol *NewSymbol = Module.addSymbol(Context, Name);
            // Create orphaned symbol for OBJECT copy relocation aliases.
            Name = stripSymbolVersion(Name);
            Symbol->setName(Name + "_copy");
            SymbolForwarding[Symbol->getUUID()] = NewSymbol->getUUID();
        }
    }
    Module.addAuxData<gtirb::schema::SymbolForwarding>(std::move(SymbolForwarding));
}

gtirb::SymAttributeSet buildSymbolicExpressionAttributes(
    gtirb::Addr EA, const VectorByEA<SymbolicExprAttribute> &SymbolicDataAttributes)
{
    const static std::map<std::string, gtirb::SymAttribute> AttributeMap = {
        // ELF (common)
        {"GOT", gtirb::SymAttribute::GOT},
        {"GOTPC", gtirb::SymAttribute::GOTPC},
        {"GOTOFF", gtirb::SymAttribute::GOTOFF},
        {"PCREL", gtirb::SymAttribute::PCREL},
        {"PLT", gtirb::SymAttribute::PLT},
        {"TPOFF", gtirb::SymAttribute::TPOFF},
        {"TPREL", gtirb::SymAttribute::TPREL},
        {"DTPREL", gtirb::SymAttribute::DTPREL},
        {"DTPOFF", gtirb::SymAttribute::DTPOFF},
        {"NTPOFF", gtirb::SymAttribute::NTPOFF},
        {"PAGE", gtirb::SymAttribute::PAGE},
        {"TLSGD", gtirb::SymAttribute::TLSGD},
        {"TLSLD", gtirb::SymAttribute::TLSLD},
        {"TLSLDM", gtirb::SymAttribute::TLSLDM},
        {"TLSDESC", gtirb::SymAttribute::TLSDESC},
        {"TLSCALL", gtirb::SymAttribute::TLSCALL},
        // ARM
        {"G0", gtirb::SymAttribute::G0},
        {"G1", gtirb::SymAttribute::G1},
        {"G2", gtirb::SymAttribute::G2},
        {"G3", gtirb::SymAttribute::G3},
        {"LO12", gtirb::SymAttribute::LO12},
        {"HI12", gtirb::SymAttribute::HI12},
        // MIPS
        {"HI", gtirb::SymAttribute::HI},
        {"LO", gtirb::SymAttribute::LO},
        {"OFST", gtirb::SymAttribute::OFST},
        // X86
        {"INDNTPOFF", gtirb::SymAttribute::INDNTPOFF},
    };
    gtirb::SymAttributeSet Attributes;

    auto Range = SymbolicDataAttributes.equal_range(EA);
    for(auto It = Range.first; It != Range.second; It++)
    {
        Attributes.insert(AttributeMap.at(It->Type));
    }

    return Attributes;
}

bool isNullReg(const std::string &reg)
{
    return reg == "NONE";
}

// Expand the SymbolForwarding table with plt references
void expandSymbolForwarding(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    auto *SymbolForwarding = Module.getAuxData<gtirb::schema::SymbolForwarding>();
    // PC-relative low relocations refer to instruction anchors, not callable
    // entries. An anchor within a PLT stub must not forward to the external
    // function, even though both symbols have the same original address.
    std::set<gtirb::UUID> InstructionAnchors;
    for(auto Expression : Module.symbolic_expressions())
    {
        if(const auto *Sym = std::get_if<gtirb::SymAddrConst>(&Expression.getSymbolicExpression());
           Sym && Sym->Attributes.count(gtirb::SymAttribute::PCREL)
           && Sym->Attributes.count(gtirb::SymAttribute::LO))
        {
            InstructionAnchors.insert(Sym->Sym->getUUID());
        }
    }
    for(auto &Output : *Program.getRelation("plt_block"))
    {
        gtirb::Addr Ea;
        std::string Name;
        Output >> Ea >> Name;
        // plt_block identifies a dynamic binding by name. A static symbol
        // table may also contain LOCAL definitions with that name (e.g. a
        // bundled legacy implementation). These are not PLT destinations.
        // Select the public binding once; iterating every namesake makes the
        // final forwarding edge depend on symbol iteration order.
        auto FoundSrc = Module.findSymbols(Ea);
        gtirb::Symbol *Dest = findFirstSymbol(Module, Name, true);
        for(gtirb::Symbol &Src : FoundSrc)
        {
            if(InstructionAnchors.count(Src.getUUID()))
                continue;
            (*SymbolForwarding)[Src.getUUID()] = Dest->getUUID();
        }
    }
    for(auto &Output : *Program.getRelation("got_reference"))
    {
        gtirb::Addr Ea;
        std::string Name;
        Output >> Ea >> Name;
        auto FoundSrc = Module.findSymbols(Ea);
        gtirb::Symbol *Dest = findFirstSymbol(Module, Name, true);
        for(gtirb::Symbol &Src : FoundSrc)
        {
            if(InstructionAnchors.count(Src.getUUID()))
                continue;
            (*SymbolForwarding)[Src.getUUID()] = Dest->getUUID();
        }
    }
}

template <class ExprType, typename... Args>
void addSymbolicExpressionToCodeBlock(gtirb::Module &Module, gtirb::Addr Addr, uint64_t Size,
                                      Args... A)
{
    if(auto it = Module.findCodeBlocksOn(Addr); !it.empty())
    {
        gtirb::CodeBlock &Block = *it.begin();
        gtirb::ByteInterval *ByteInterval = Block.getByteInterval();
        std::optional<gtirb::Addr> BaseAddr = ByteInterval->getAddress();
        assert(BaseAddr && "Found byte interval without address.");
        // In ARM we substract one for symexprs in thumb mode.
        if(Module.getISA() == gtirb::ISA::ARM)
        {
            Addr -= static_cast<uint64_t>(Addr) & 1;
        }
        uint64_t BlockOffset = static_cast<uint64_t>(Addr - *BaseAddr);
        ByteInterval->addSymbolicExpression<ExprType>(BlockOffset, A...);
        if(auto *Sizes = Module.getAuxData<gtirb::schema::SymbolicExpressionSizes>())
        {
            gtirb::Offset ExpressionOffset = gtirb::Offset(ByteInterval->getUUID(), BlockOffset);
            (*Sizes)[ExpressionOffset] = Size;
        }
    }
}

void buildSymbolicExpr(gtirb::Module &Module, const gtirb::Addr &Ea,
                       const SymbolicInfo &SymbolicInfo)
{
    gtirb::SymAttributeSet Attrs =
        buildSymbolicExpressionAttributes(Ea, SymbolicInfo.SymbolicExprAttributes);
    // SymAddr case
    if(const auto SymExpr = SymbolicInfo.SymbolicExprs.find(Ea);
       SymExpr != SymbolicInfo.SymbolicExprs.end())
    {
        gtirb::Symbol *FoundSymbol =
            findExpressionSymbol(Module, SymbolicInfo.SymbolAddresses, Ea, 1, SymExpr->Symbol);
        // FIXME: We need to handle overlapping sections here.
        addSymbolicExpressionToCodeBlock<gtirb::SymAddrConst>(Module, Ea, SymExpr->Size,
                                                              SymExpr->Addend, FoundSymbol, Attrs);
        // Symbol-Symbol case
    }
    else if(const auto SymExpr = SymbolicInfo.SymbolMinusSymbolSymbolicExprs.find(Ea);
            SymExpr != SymbolicInfo.SymbolMinusSymbolSymbolicExprs.end())
    {
        gtirb::Symbol *FoundSymbol1 =
            findExpressionSymbol(Module, SymbolicInfo.SymbolAddresses, Ea, 1, SymExpr->Symbol1);
        gtirb::Symbol *FoundSymbol2 =
            findExpressionSymbol(Module, SymbolicInfo.SymbolAddresses, Ea, 2, SymExpr->Symbol2);
        addSymbolicExpressionToCodeBlock<gtirb::SymAddrAddr>(
            Module, Ea, SymExpr->Size, static_cast<int64_t>(SymExpr->Scale), SymExpr->Offset,
            FoundSymbol2, FoundSymbol1, Attrs);
    }
}

bool hasSymbolicExpr(const SymbolicInfo &SymbolicInfo, const gtirb::Addr &Ea)
{
    return SymbolicInfo.SymbolicExprs.find(Ea) != SymbolicInfo.SymbolicExprs.end()
           || SymbolicInfo.SymbolMinusSymbolSymbolicExprs.find(Ea)
                  != SymbolicInfo.SymbolMinusSymbolSymbolicExprs.end();
}

void buildSymbolicExprOnce(gtirb::Module &Module, const gtirb::Addr &Ea,
                           const SymbolicInfo &SymbolicInfo, std::set<gtirb::Addr> &Built)
{
    if(Built.insert(Ea).second)
    {
        buildSymbolicExpr(Module, Ea, SymbolicInfo);
    }
}

void buildCodeSymbolicInformation(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    std::set<gtirb::Addr> Code;
    for(auto &output : *Program.getRelation("final_code_in_refined_block"))
    {
        gtirb::Addr EA;
        output >> EA;
        Code.insert(EA);
    }

    SymbolicInfo symbolicInfo{
        convertSortedRelation<VectorByEA<SymbolicExpr>>("symbolic_expr", Program),
        convertSortedRelation<VectorByEA<SymExprSymbolMinusSymbol>>(
            "symbolic_expr_symbol_minus_symbol", Program),
        convertSortedRelation<VectorByEA<SymbolicExprAttribute>>("symbolic_expr_attribute",
                                                                 Program),
        convertSortedRelation<VectorByEA<SymbolicExprSymbolAddress>>(
            "symbolic_expr_symbol_address", Program)};
    std::map<gtirb::Addr, DecodedInstruction> decodedInstructions =
        recoverInstructions(Program, Code);

    std::set<gtirb::Addr> BuiltSymbolicExprs;
    for(auto &EA : Code)
    {
        const auto Inst = decodedInstructions.find(EA);
        assert(Inst != decodedInstructions.end());
        for(auto &Op : Inst->second.Operands)
        {
            if(std::get_if<ImmOp>(&Op.second))
            {
                buildSymbolicExprOnce(
                    Module, gtirb::Addr(Inst->first + Inst->second.immediateOffset), symbolicInfo,
                    BuiltSymbolicExprs);
            }
            if(std::get_if<IndirectOp>(&Op.second))
            {
                buildSymbolicExprOnce(
                    Module, gtirb::Addr(Inst->first + Inst->second.displacementOffset),
                    symbolicInfo, BuiltSymbolicExprs);
            }
        }

        if(hasSymbolicExpr(symbolicInfo, Inst->first))
        {
            buildSymbolicExprOnce(Module, Inst->first, symbolicInfo, BuiltSymbolicExprs);
        }
    }
}

void buildCodeBlocks(gtirb::Context &Context, gtirb::Module &Module,
                     souffle::SouffleProgram &Program)
{
    auto BlockInfo =
        convertSortedRelation<VectorByEA<BlockInformation>>("final_block_information", Program);

    // Final relations are filtered only after the complete provisional graph
    // has supplied positive references and padding refusal evidence.
    for(auto &Tuple : *Program.getRelation("final_refined_block"))
    {
        gtirb::Addr BlockAddress;
        Tuple >> BlockAddress;

        if(auto Sections = Module.findSectionsOn(BlockAddress); !Sections.empty())
        {
            gtirb::Section &Section = *Sections.begin();
            uint64_t BlockSize = BlockInfo.find(BlockAddress)->size;
            if(auto It = Section.findByteIntervalsOn(BlockAddress); !It.empty())
            {
                if(gtirb::ByteInterval &ByteInterval = *It.begin(); ByteInterval.getAddress())
                {
                    uint64_t BlockOffset = BlockAddress - *ByteInterval.getAddress();
                    gtirb::DecodeMode DecodeMode = gtirb::DecodeMode::Default;
                    if((static_cast<uint64_t>(BlockAddress) & 1)
                       && (Module.getISA() == gtirb::ISA::ARM))
                    {
                        DecodeMode = gtirb::DecodeMode::Thumb;
                    }
                    ByteInterval.addBlock<gtirb::CodeBlock>(Context, BlockOffset, BlockSize,
                                                            DecodeMode);
                }
            }
        }
    }
}

void buildLiveRegisters(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    std::vector<std::string> RegisterNames;
    for(auto &Output : *Program.getRelation("live_register_name"))
    {
        uint64_t Index;
        std::string Name;
        Output >> Index >> Name;
        if(Index >= 128)
        {
            std::cerr << "WARNING: live-register index " << Index << " is too large\n";
            continue;
        }
        if(RegisterNames.size() <= Index)
        {
            RegisterNames.resize(Index + 1);
        }
        RegisterNames[Index] = std::move(Name);
    }

    Module.removeAuxData<gtirb::schema::LiveRegisterNames>();
    Module.removeAuxData<gtirb::schema::LiveRegisterSets>();
    Module.removeAuxData<gtirb::schema::LiveRegisterSetsHigh>();
    Module.removeAuxData<gtirb::schema::LiveRegisterFlagRule>();
    if(RegisterNames.empty())
    {
        return;
    }

    std::map<gtirb::Addr, std::vector<gtirb::Offset>> InstructionOffsets;
    gtirb::schema::LiveRegisterSets::Type RegisterSets;
    gtirb::schema::LiveRegisterSetsHigh::Type RegisterSetsHigh;
    const bool Wide = RegisterNames.size() > 64;
    for(auto &Output : *Program.getRelation("final_code_in_refined_block"))
    {
        gtirb::Addr EA, BlockAddress;
        Output >> EA >> BlockAddress;
        auto Blocks = Module.findCodeBlocksAt(BlockAddress);
        for(gtirb::CodeBlock &Block : Blocks)
        {
            if(EA < BlockAddress || EA - BlockAddress >= Block.getSize())
            {
                continue;
            }
            gtirb::Offset Offset(Block.getUUID(), EA - BlockAddress);
            // An instruction can belong to several overlapping refined blocks.
            InstructionOffsets[EA].push_back(Offset);
            RegisterSets.emplace(Offset, 0);
            if(Wide)
                RegisterSetsHigh.emplace(Offset, 0);
        }
    }

    for(auto &Output : *Program.getRelation("live_register"))
    {
        gtirb::Addr EA;
        uint64_t Index;
        Output >> EA >> Index;
        if(Index < RegisterNames.size())
        {
            auto It = InstructionOffsets.find(EA);
            if(It != InstructionOffsets.end())
            {
                for(const gtirb::Offset &Offset : It->second)
                {
                    auto &Sets = Index < 64 ? RegisterSets : RegisterSetsHigh;
                    Sets[Offset] |= uint64_t{1} << (Index % 64);
                }
            }
        }
    }

    Module.addAuxData<gtirb::schema::LiveRegisterNames>(std::move(RegisterNames));
    Module.addAuxData<gtirb::schema::LiveRegisterSets>(std::move(RegisterSets));
    if(Wide)
        Module.addAuxData<gtirb::schema::LiveRegisterSetsHigh>(std::move(RegisterSetsHigh));
    Module.addAuxData<gtirb::schema::LiveRegisterFlagRule>(std::string("callee-entry"));
}

// Create DataObjects for labeled objects in the BSS sections, without adding
// data to the ImageByteMap.

void buildBSS(gtirb::Context &context, gtirb::Module &module, souffle::SouffleProgram &Program)
{
    auto bssData = convertSortedRelation<std::set<gtirb::Addr>>("bss_data", Program);
    for(auto &output : *Program.getRelation("bss_section"))
    {
        std::string sectionName;
        output >> sectionName;
        const auto bss_sections = module.findSections(sectionName);
        for(const auto &bss_section : bss_sections)
        {
            // for each bss section we divide in data objects according to the bss_data markers that
            // fall within the range of the section
            auto beginning = bssData.lower_bound(bss_section.getAddress().value());
            // end points to the address at the end of the bss section
            auto end = bssData.lower_bound(*addressLimit(bss_section));
            for(auto i = beginning; i != end; ++i)
            {
                auto next = i;
                next++;
                if(auto it = module.findByteIntervalsOn(*i); !it.empty())
                {
                    gtirb::ByteInterval &byteInterval = *it.begin();
                    uint64_t blockOffset = *i - byteInterval.getAddress().value();
                    byteInterval.addBlock<gtirb::DataBlock>(context, blockOffset,
                                                            static_cast<uint64_t>(*next - *i));
                }
            }
        }
    }
}

void buildDataBlocks(gtirb::Context &Context, gtirb::Module &Module,
                     souffle::SouffleProgram &Program, const PlainDataWords &PlainWords)
{
    auto SymbolicExprs = convertSortedRelation<VectorByEA<SymbolicExpr>>("symbolic_expr", Program);
    auto SymbolMinusSymbol = convertSortedRelation<VectorByEA<SymExprSymbolMinusSymbol>>(
        "symbolic_expr_symbol_minus_symbol", Program);

    auto DataStrings = convertSortedRelation<VectorByEA<StringDataObject>>("string", Program);
    auto SymbolSpecialTypes =
        convertSortedRelation<VectorByEA<SymbolSpecialType>>("symbol_special_encoding", Program);
    auto DataBoundary =
        convertSortedRelation<std::set<gtirb::Addr>>("data_object_boundary", Program);
    auto SymbolicExprAttributes = convertSortedRelation<VectorByEA<SymbolicExprAttribute>>(
        "symbolic_expr_attribute", Program);
    auto SymbolAddresses = convertSortedRelation<VectorByEA<SymbolicExprSymbolAddress>>(
        "symbolic_expr_symbol_address", Program);

    std::map<gtirb::UUID, std::string> TypesTable;

    std::map<gtirb::Offset, uint64_t> SymbolicSizes;

    for(auto &Output : *Program.getRelation("final_initialized_data_segment"))
    {
        gtirb::Addr Begin, End;
        Output >> Begin >> End;
        // we don't create data blocks that exceed the data segment
        DataBoundary.insert(End);
        for(auto CurrentAddr = Begin; CurrentAddr < End;
            /*incremented in each case*/)
        {
            gtirb::DataBlock *DataBlock = nullptr;
            if(auto It = Module.findByteIntervalsOn(CurrentAddr); !It.empty())
            {
                if(gtirb::ByteInterval &ByteInterval = *It.begin(); ByteInterval.getAddress())
                {
                    // do not cross byte intervals.
                    DataBoundary.insert(*ByteInterval.getAddress() + ByteInterval.getSize());
                    uint64_t blockOffset = CurrentAddr - *ByteInterval.getAddress();
                    gtirb::Offset Offset = gtirb::Offset(ByteInterval.getUUID(), blockOffset);

                    // Keep the block's extent and original bytes, with no expression or size entry.
                    if(const auto Word = PlainWords.find(CurrentAddr); Word != PlainWords.end())
                    {
                        DataBlock = gtirb::DataBlock::Create(Context, Word->second);
                    }
                    else if(const auto SymExpr = SymbolicExprs.find(CurrentAddr);
                       SymExpr != SymbolicExprs.end())
                    {
                        DataBlock = gtirb::DataBlock::Create(Context, SymExpr->Size);
                        gtirb::Symbol *foundSymbol = findExpressionSymbol(
                            Module, SymbolAddresses, CurrentAddr, 1, SymExpr->Symbol);
                        gtirb::SymAttributeSet Attributes =
                            buildSymbolicExpressionAttributes(CurrentAddr, SymbolicExprAttributes);

                        ByteInterval.addSymbolicExpression<gtirb::SymAddrConst>(
                            blockOffset, SymExpr->Addend, foundSymbol, Attributes);
                        SymbolicSizes[Offset] = SymExpr->Size;
                    }
                    else if(const auto SymExprSymMinusSym = SymbolMinusSymbol.find(CurrentAddr);
                            SymExprSymMinusSym != SymbolMinusSymbol.end())
                    {
                        DataBlock = gtirb::DataBlock::Create(Context, SymExprSymMinusSym->Size);
                        gtirb::Symbol *Sym1 = findExpressionSymbol(
                            Module, SymbolAddresses, CurrentAddr, 1, SymExprSymMinusSym->Symbol1);
                        gtirb::Symbol *Sym2 = findExpressionSymbol(
                            Module, SymbolAddresses, CurrentAddr, 2, SymExprSymMinusSym->Symbol2);
                        gtirb::SymAttributeSet Attributes =
                            buildSymbolicExpressionAttributes(CurrentAddr, SymbolicExprAttributes);

                        ByteInterval.addSymbolicExpression<gtirb::SymAddrAddr>(
                            blockOffset, static_cast<int64_t>(SymExprSymMinusSym->Scale),
                            SymExprSymMinusSym->Offset, Sym2, Sym1, Attributes);
                        SymbolicSizes[Offset] = SymExprSymMinusSym->Size;
                    }
                    // string
                    else if(const auto S = DataStrings.find(CurrentAddr); S != DataStrings.end())
                    {
                        // A relocation can name an interior string suffix.
                        // Honor that label just as for ordinary data, otherwise
                        // its symbol remains integral and cannot move at relink.
                        auto NextBoundary = DataBoundary.upper_bound(CurrentAddr);
                        auto StringEnd = S->End;
                        if(NextBoundary != DataBoundary.end() && *NextBoundary < StringEnd)
                            StringEnd = *NextBoundary;
                        DataBlock = gtirb::DataBlock::Create(Context, StringEnd - CurrentAddr);
                        // A truncated prefix need not end in NUL (or even at a
                        // character boundary). Emit its exact raw bytes rather
                        // than retaining a whole-string encoding annotation.
                        if(StringEnd == S->End)
                            TypesTable[DataBlock->getUUID()] = S->Encoding;
                    }
                    else
                    {
                        // Accumulate region with no symbols into a single DataBlock.
                        auto NextDataObject = DataBoundary.lower_bound(CurrentAddr + 1);
                        DataBlock =
                            gtirb::DataBlock::Create(Context, *NextDataObject - CurrentAddr);
                    }
                    // symbol special types
                    const auto specialType = SymbolSpecialTypes.find(CurrentAddr);
                    if(specialType != SymbolSpecialTypes.end())
                        TypesTable[DataBlock->getUUID()] = specialType->Type;
                    ByteInterval.addBlock(blockOffset, DataBlock);
                    CurrentAddr += DataBlock->getSize();
                }
            }
            else
            {
                std::cerr << "ByteInterval at address " << CurrentAddr << " not found" << std::endl;
                exit(1);
            }
        }
    }
    buildBSS(Context, Module, Program);
    Module.addAuxData<gtirb::schema::Encodings>(std::move(TypesTable));
    Module.addAuxData<gtirb::schema::SymbolicExpressionSizes>(std::move(SymbolicSizes));
}

void buildAlignments(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    auto Alignments = convertSortedRelation<VectorByEA<Alignment>>("alignment", Program);

    auto *Alignment = Module.getAuxData<gtirb::schema::Alignment>();
    if(!Alignment)
    {
        // Create one if none exists.
        std::map<gtirb::UUID, uint64_t> Tmp;
        Module.addAuxData<gtirb::schema::Alignment>(std::move(Tmp));
        Alignment = Module.getAuxData<gtirb::schema::Alignment>();
    }

    for(auto &AlignInfo : Alignments)
    {
        if(auto BlockIt = Module.findBlocksAt(AlignInfo.EA); !BlockIt.empty())
        {
            gtirb::Node &Block = BlockIt.front();
            (*Alignment)[Block.getUUID()] = AlignInfo.Num;
        }
    }
}

void connectSymbolsToBlocks(gtirb::Context &Context, gtirb::Module &Module,
                            souffle::SouffleProgram &Program)
{
    auto *Alignment = Module.getAuxData<gtirb::schema::Alignment>();
    auto *SymbolInfo = Module.getAuxData<gtirb::schema::ElfSymbolInfo>();

    // Assign communal symbols (.comm) to ProxyBlocks; communal variables are
    // allocated by the linker and are not initialized.
    if(SymbolInfo)
    {
        for(auto [Uuid, Info] : *SymbolInfo)
        {
            uint64_t SectionIndex = std::get<4>(Info);
            constexpr uint64_t SHN_COMMON = 0xfff2;
            if(SectionIndex == SHN_COMMON)
            {
                gtirb::Node *Node = gtirb::Node::getByUUID(Context, Uuid);
                if(auto *Symbol = gtirb::dyn_cast_or_null<gtirb::Symbol>(Node);
                   Symbol && Symbol->getAddress())
                {
                    // Alignment is stored in the symbol's value field.
                    if(Alignment)
                    {
                        (*Alignment)[Uuid] = static_cast<uint64_t>(*Symbol->getAddress());
                    }
                    Symbol->setReferent(Module.addProxyBlock(Context));
                }
            }
        }
    }
    for(auto &T : *Program.getRelation("symbol_at_end"))
    {
        gtirb::Addr EA;
        std::string SymbolName;
        T >> EA >> SymbolName;
        if(gtirb::Symbol *Sym = findSymbol(Module, EA, SymbolName))
        {
            Sym->setAtEnd(true);
        }
    }
    for(auto &T : *Program.getRelation("symbol_before_section_beg"))
    {
        gtirb::Addr EA, NewEA;
        std::string SymbolName;
        T >> EA >> SymbolName >> NewEA;
        if(gtirb::Symbol *Sym = findSymbol(Module, EA, SymbolName))
        {
            Sym->setAddress(NewEA);
            std::cerr << "WARNING: Moving symbol to first block of section: " << Sym->getName()
                      << std::endl;
        }
    }

    std::map<gtirb::Symbol *, std::tuple<gtirb::Node *, bool>> ConnectToBlock;
    for(auto &Symbol : Module.symbols_by_addr())
    {
        // ELF absolute values are not section-relative addresses. A constant
        // can numerically coincide with a block (including a skipped unwind
        // section); binding it there makes it move or disappear on relayout.
        if(SymbolInfo)
        {
            constexpr uint64_t SHN_ABS = 0xfff1;
            auto It = SymbolInfo->find(Symbol.getUUID());
            if(It != SymbolInfo->end() && std::get<4>(It->second) == SHN_ABS)
            {
                continue;
            }
        }
        if(Symbol.getAddress())
        {
            gtirb::Addr Addr = *Symbol.getAddress();
            if(Symbol.getAtEnd())
            {
                if(auto BlockIt = Module.findBlocksOn(Addr - 1); !BlockIt.empty())
                {
                    gtirb::Node &Block = BlockIt.front();
                    ConnectToBlock[&Symbol] = {&Block, true};
                    continue;
                }
            }
            else
            {
                if(auto BlockIt = Module.findBlocksAt(Addr); !BlockIt.empty())
                {
                    gtirb::Node &Block = BlockIt.front();
                    ConnectToBlock[&Symbol] = {&Block, false};
                    continue;
                }

                if((Module.getISA() == gtirb::ISA::ARM) && ((static_cast<uint64_t>(Addr) & 1) == 0))
                {
                    // If a Thumb block starts here, connect to it.
                    // CodeBlocks still are located at +1 until shiftThumbBlocks() executes.
                    if(auto It = Module.findCodeBlocksAt(Addr + 1); !It.empty())
                    {
                        gtirb::CodeBlock &Block = It.front();
                        ConnectToBlock[&Symbol] = {&Block, false};
                        continue;
                    }
                }
            }
            if(auto It = Module.findCodeBlocksOn(Addr); !It.empty())
            {
                gtirb::CodeBlock &Block = It.front();
                if(Addr > *Block.getAddress())
                {
                    std::cerr << "WARNING: Found integral symbol pointing into existing block:"
                              << Symbol.getName() << std::endl;
                    continue;
                }
            }
            if(auto It = Module.findDataBlocksOn(Addr); !It.empty())
            {
                gtirb::DataBlock &Block = It.front();
                if(Addr > *Block.getAddress())
                {
                    std::cerr << "WARNING: Found integral symbol pointing into existing block: "
                              << Symbol.getName() << std::endl;
                    continue;
                }
            }
            if(auto It = Module.findSectionsOn(Addr - 1); !It.empty())
            {
                if(gtirb::Section &Section = It.front(); Section.getAddress() && Section.getSize())
                {
                    // Symbol points to byte immediately following section.
                    if(Addr == (*Section.getAddress() + *Section.getSize()))
                    {
                        if(auto BlockIt = Section.findBlocksOn(Addr - 1); !BlockIt.empty())
                        {
                            gtirb::Node &Block = BlockIt.front();
                            ConnectToBlock[&Symbol] = {&Block, true};
                            continue;
                        }
                    }
                }
            }
        }
    }
    for(auto [Symbol, T] : ConnectToBlock)
    {
        auto [Node, AtEnd] = T;
        if(gtirb::CodeBlock *CodeBlock = gtirb::dyn_cast_or_null<gtirb::CodeBlock>(Node))
        {
            Symbol->setReferent(CodeBlock);
            Symbol->setAtEnd(AtEnd);
        }
        else if(gtirb::DataBlock *DataBlock = gtirb::dyn_cast_or_null<gtirb::DataBlock>(Node))
        {
            Symbol->setReferent(DataBlock);
            Symbol->setAtEnd(AtEnd);
        }
    }
    // Connect remaining undefined external symbols to `ProxyBlocks'.
    auto *SymbolForwarding = Module.getAuxData<gtirb::schema::SymbolForwarding>();
    if(SymbolForwarding && SymbolInfo)
    {
        for(auto Forward : *SymbolForwarding)
        {
            gtirb::Node *Node = gtirb::Node::getByUUID(Context, std::get<1>(Forward));
            if(auto *Symbol = gtirb::dyn_cast_or_null<gtirb::Symbol>(Node))
            {
                if(Symbol->hasReferent())
                {
                    continue;
                }
                if(auto It = SymbolInfo->find(Symbol->getUUID()); It != SymbolInfo->end())
                {
                    if(uint64_t SectionIndex = std::get<4>(It->second); SectionIndex == 0)
                    {
                        gtirb::ProxyBlock *ExternalBlock = Module.addProxyBlock(Context);
                        Symbol->setReferent(ExternalBlock);
                    }
                }
            }
        }
    }
}

void buildFunctions(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    std::map<gtirb::UUID, std::set<gtirb::UUID>> FunctionEntries;
    std::map<gtirb::Addr, gtirb::UUID> FunctionEntry2Function;
    std::map<gtirb::UUID, gtirb::UUID> FunctionNames;
    boost::uuids::random_generator Generator;

    for(auto &T : *Program.getRelation("final_function_entry_name"))
    {
        gtirb::Addr FunctionEntry;
        std::string FunctionName;
        T >> FunctionEntry >> FunctionName;

        auto BlockRange = Module.findCodeBlocksAt(FunctionEntry);
        if(!BlockRange.empty())
        {
            const gtirb::UUID &EntryBlockUUID = BlockRange.begin()->getUUID();
            gtirb::UUID FunctionUUID = Generator();

            FunctionEntry2Function[FunctionEntry] = FunctionUUID;
            FunctionEntries[FunctionUUID].insert(EntryBlockUUID);

            gtirb::Symbol *FunctionNameSymbol = findSymbol(Module, FunctionEntry, FunctionName);
            if(!FunctionNameSymbol)
            {
                std::cerr << "Missing function symbol " << FunctionName << " at "
                          << FunctionEntry << std::endl;
                exit(1);
            }

            FunctionNames.insert({FunctionUUID, FunctionNameSymbol->getUUID()});
        }
    }

    std::map<gtirb::UUID, std::set<gtirb::UUID>> FunctionBlocks;
    for(auto &T : *Program.getRelation("final_in_function"))
    {
        gtirb::Addr BlockAddr, FunctionEntryAddr;
        T >> BlockAddr >> FunctionEntryAddr;
        auto BlockRange = Module.findCodeBlocksOn(BlockAddr);
        if(!BlockRange.empty())
        {
            gtirb::CodeBlock *Block = &*BlockRange.begin();
            gtirb::UUID FunctionEntryUUID = FunctionEntry2Function[FunctionEntryAddr];
            FunctionBlocks[FunctionEntryUUID].insert(Block->getUUID());
        }
    }

    Module.addAuxData<gtirb::schema::FunctionEntries>(std::move(FunctionEntries));
    Module.addAuxData<gtirb::schema::FunctionBlocks>(std::move(FunctionBlocks));
    Module.addAuxData<gtirb::schema::FunctionNames>(std::move(FunctionNames));
}

gtirb::EdgeType getEdgeType(const std::string &type)
{
    if(type == "branch")
        return gtirb::EdgeType::Branch;
    if(type == "call")
        return gtirb::EdgeType::Call;
    if(type == "return")
        return gtirb::EdgeType::Return;
    // TODO syscall and sysret
    return gtirb::EdgeType::Fallthrough;
}

std::map<gtirb::Addr, std::string> getPltBlocks(gtirb::Module &Module,
                                                souffle::SouffleProgram &Program)
{
    std::map<gtirb::Addr, std::string> Res;
    for(auto &Output : *Program.getRelation("plt_block"))
    {
        gtirb::Addr Ea;
        std::string Name;
        Output >> Ea >> Name;
        Res[Ea] = Name;
    }
    return Res;
}

void buildCFG(gtirb::Context &Context, gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    auto &Cfg = Module.getIR()->getCFG();
    for(auto &Output : *Program.getRelation("final_cfg_edge"))
    {
        gtirb::Addr SrcAddr, DestAddr;
        std::string Conditional, Indirect, Type;
        Output >> SrcAddr >> DestAddr >> Conditional >> Indirect >> Type;

        // ddisasm guarantees that these blocks exist
        const gtirb::CodeBlock *Src = &*Module.findCodeBlocksOn(SrcAddr).begin();
        const gtirb::CodeBlock *Dest = &*Module.findCodeBlocksOn(DestAddr).begin();

        auto IsConditional = Conditional == "true" ? gtirb::ConditionalEdge::OnTrue
                                                   : gtirb::ConditionalEdge::OnFalse;
        auto IsIndirect =
            Indirect == "true" ? gtirb::DirectEdge::IsIndirect : gtirb::DirectEdge::IsDirect;
        gtirb::EdgeType edgeType = getEdgeType(Type);

        auto E = addEdge(Src, Dest, Cfg);
        Cfg[*E] = std::make_tuple(IsConditional, IsIndirect, edgeType);
    }
    auto *TopBlock = Module.addProxyBlock(Context);
    for(auto &Output : *Program.getRelation("final_cfg_edge_to_top"))
    {
        gtirb::Addr SrcAddr;
        std::string Conditional, Type;
        Output >> SrcAddr >> Conditional >> Type;
        const gtirb::CodeBlock *Src = &*Module.findCodeBlocksOn(SrcAddr).begin();
        auto isConditional = Conditional == "true" ? gtirb::ConditionalEdge::OnTrue
                                                   : gtirb::ConditionalEdge::OnFalse;
        gtirb::EdgeType EdgeType = getEdgeType(Type);
        auto E = addEdge(Src, TopBlock, Cfg);
        Cfg[*E] = std::make_tuple(isConditional, gtirb::DirectEdge::IsIndirect, EdgeType);
    }
    auto PltBlocks = getPltBlocks(Module, Program);
    for(auto &T : *Program.getRelation("final_cfg_edge_to_symbol"))
    {
        gtirb::Addr EA;
        std::string Name;
        std::string Conditional, Indirect, Type;
        T >> EA >> Name >> Conditional >> Indirect >> Type;

        const gtirb::CodeBlock *CodeBlock = &*Module.findCodeBlocksOn(EA).begin();
        auto It = Module.findSymbols(Name);
        if(It.empty())
        {
            std::cerr << "WARNING: failed to find symbols for " << Name << " in cfg_edge_to_symbol("
                      << EA << "," << Name << "," << Type << ")\n";
            continue;
        }

        gtirb::Symbol &Symbol = *It.begin();
        gtirb::CfgNode *ExternalBlock = Symbol.getReferent<gtirb::ProxyBlock>();
        if(!ExternalBlock)
        {
            gtirb::CodeBlock *TgtCodeBlock = Symbol.getReferent<gtirb::CodeBlock>();
            if(TgtCodeBlock)
            {
                auto TgtAddr = TgtCodeBlock->getAddress();
                if(TgtAddr.has_value())
                {
                    // If TgtCodeBlock is a PltBlock, invalidate it here
                    // so that a ProxyBlock can be created instead.
                    // See the comment in examples/ex_plt_cfg_edge/ex.c
                    auto PltBlockIt = PltBlocks.find(TgtAddr.value());
                    if(PltBlockIt != PltBlocks.end())
                    {
                        TgtCodeBlock = nullptr;
                    }
                }
            }
            if(TgtCodeBlock)
            {
                std::cerr
                    << "WARNING: symbol " << Name
                    << " expected to be undefined, but it is attached to code block at address "
                    << TgtCodeBlock->getAddress() << std::endl;
                ExternalBlock = TgtCodeBlock;
            }
            else
            {
                // Create a ProxyBlock if the symbol does not already reference one.
                gtirb::ProxyBlock *NewProxyBlock = Module.addProxyBlock(Context);
                Symbol.setReferent(NewProxyBlock);
                ExternalBlock = NewProxyBlock;
            }
        }

        auto IsConditional = Conditional == "true" ? gtirb::ConditionalEdge::OnTrue
                                                   : gtirb::ConditionalEdge::OnFalse;
        auto IsIndirect =
            Indirect == "true" ? gtirb::DirectEdge::IsIndirect : gtirb::DirectEdge::IsDirect;
        gtirb::EdgeType EdgeType = getEdgeType(Type);
        auto E = addEdge(CodeBlock, ExternalBlock, Cfg);
        Cfg[*E] = {IsConditional, IsIndirect, EdgeType};
    }
}

// In general, it is expected that findOffsets returns a vector with zero or one items
// because blocks and data objects typically do not overlap.
std::vector<gtirb::Offset> findOffsets(gtirb::Module &module, gtirb::Addr ea)
{
    std::vector<gtirb::Offset> offsets;
    for(auto &block : module.findCodeBlocksOn(ea))
    {
        offsets.push_back(gtirb::Offset(block.getUUID(), ea - block.getAddress().value()));
    }
    for(auto &dataObject : module.findDataBlocksOn(ea))
    {
        offsets.push_back(
            gtirb::Offset(dataObject.getUUID(), ea - dataObject.getAddress().value()));
    }
    return offsets;
}

void updateComment(gtirb::Module &module, std::map<gtirb::Offset, std::string> &comments,
                   gtirb::Addr ea, std::string newComment)
{
    std::vector<gtirb::Offset> matchingOffsets = findOffsets(module, ea);
    for(gtirb::Offset &offset : matchingOffsets)
    {
        auto existing = comments.find(offset);
        if(existing != comments.end())
        {
            existing->second += ", ";
            existing->second += newComment;
        }
        else
            comments[offset] = newComment;
    }
}

void buildCfiDirectives(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    std::map<gtirb::Offset, std::vector<std::tuple<std::string, std::vector<int64_t>, gtirb::UUID>>>
        CfiDirectives;
    for(auto &output : *Program.getRelation("final_cfi_directive"))
    {
        gtirb::Addr BlockAddr;
        std::string Directive, Reference;
        uint64_t Disp, LocalIndex, NumOperands;
        int64_t Op1, Op2;
        output >> BlockAddr >> Disp >> LocalIndex >> Directive >> Reference >> NumOperands >> Op1
            >> Op2;
        std::vector<int64_t> Operands;
        // cfi_escape directives have a sequence of bytes as operands (the raw bytes of the
        // dwarf instruction). The address 'Reference' points to these bytes.
        if(Directive == ".cfi_escape")
        {
            gtirb::Addr BytesLocation = gtirb::Addr(Op1);
            if(const auto It = Module.findByteIntervalsOn(BytesLocation); !It.empty())
            {
                if(const gtirb::ByteInterval &Interval = *It.begin(); Interval.getAddress())
                {
                    auto Begin =
                        Interval.bytes_begin<uint8_t>() + (BytesLocation - *Interval.getAddress());
                    auto End = Begin + NumOperands;
                    for(uint8_t Byte : boost::make_iterator_range(Begin, End))
                    {
                        Operands.push_back(static_cast<int64_t>(Byte));
                    }
                }
            }
        }
        else
        {
            if(NumOperands > 0)
                Operands.push_back(Op1);
            if(NumOperands > 1)
                Operands.push_back(Op2);
        }

        auto BlockRange = Module.findCodeBlocksOn(BlockAddr);
        if(BlockRange.begin() != BlockRange.end() && BlockAddr == BlockRange.begin()->getAddress())
        {
            gtirb::Offset Offset(BlockRange.begin()->getUUID(), Disp);
            if(CfiDirectives[Offset].size() < LocalIndex + 1)
                CfiDirectives[Offset].resize(LocalIndex + 1);

            if(Directive != ".cfi_escape" && Reference != "")
            {
                // for normal directives (not cfi_escape) the Reference points to a symbol.
                gtirb::Symbol *Symbol = findFirstSymbol(Module, Reference);
                CfiDirectives[Offset][LocalIndex] =
                    std::make_tuple(Directive, Operands, Symbol->getUUID());
            }
            else
            {
                gtirb::UUID Uuid;
                CfiDirectives[Offset][LocalIndex] = std::make_tuple(Directive, Operands, Uuid);
            }
        }
    }
    Module.addAuxData<gtirb::schema::CfiDirectives>(std::move(CfiDirectives));
}

// Resolve ambiguous ARM LSDA spellings only after referents are connected.
// Unique names retain the exact CFI UUID emitted by buildCfiDirectives.
void resolveArm64CfiLsdaSymbols(gtirb::Context &Context, gtirb::Module &Module,
                                souffle::SouffleProgram &Program)
{
    auto *References = Program.getRelation("arm64_cfi_lsda_reference");
    auto *Cfi = Module.getAuxData<gtirb::schema::CfiDirectives>();
    if(!References || !Cfi)
        return;
    std::map<gtirb::Addr, gtirb::Addr> Targets;
    for(auto &Row : *References)
    {
        gtirb::Addr Function, Target;
        Row >> Function >> Target;
        Targets.emplace(Function, Target);
    }
    for(auto &[Offset, Directives] : *Cfi)
    {
        auto *Block = gtirb::dyn_cast_or_null<gtirb::CodeBlock>(
            gtirb::Node::getByUUID(Context, Offset.ElementId));
        if(!Block || !Block->getAddress())
            continue;
        auto Target = Targets.find(*Block->getAddress() + Offset.Displacement);
        if(Target == Targets.end())
            continue;
        for(auto &[Directive, Operands, Uuid] : Directives)
        {
            if(Directive != ".cfi_lsda")
                continue;
            auto *Symbol = gtirb::dyn_cast_or_null<gtirb::Symbol>(
                gtirb::Node::getByUUID(Context, Uuid));
            if(!Symbol)
                continue;
            auto Candidates = Module.findSymbols(Symbol->getName());
            if(std::distance(Candidates.begin(), Candidates.end()) <= 1)
                continue;
            gtirb::Symbol *Resolved = nullptr;
            for(auto &Candidate : Candidates)
            {
                auto *Data = Candidate.getReferent<gtirb::DataBlock>();
                auto *Interval = Data ? Data->getByteInterval() : nullptr;
                auto *Section = Interval ? Interval->getSection() : nullptr;
                if(Section && Section->isFlagSet(gtirb::SectionFlag::Loaded)
                   && Candidate.getAddress() == Target->second)
                {
                    Resolved = &Candidate;
                    break;
                }
            }
            if(!Resolved)
                throw std::runtime_error("No AArch64 LSDA symbol at its recovered address");
            Uuid = Resolved->getUUID();
        }
    }
}

void buildSehTable(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    if(Module.getFileFormat() != gtirb::FileFormat::PE)
    {
        return;
    }

    std::set<gtirb::UUID> Handlers;

    for(auto &T : *Program.getRelation("pe_exception_handler"))
    {
        gtirb::Addr EA;
        T >> EA;

        if(const auto It = Module.findCodeBlocksAt(EA); !It.empty())
        {
            gtirb::CodeBlock &Block = *It.begin();
            Handlers.insert(Block.getUUID());
        }
    };

    Module.addAuxData<gtirb::schema::PeSafeExceptionHandlers>(std::move(Handlers));
}

void buildPadding(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    std::map<gtirb::Offset, uint64_t> Padding;
    for(auto &Output : *Program.getRelation("padding"))
    {
        gtirb::Addr EA;
        uint64_t Size;
        Output >> EA >> Size;
        if(auto It = Module.findByteIntervalsOn(EA); !It.empty())
        {
            if(gtirb::ByteInterval &ByteInterval = *It.begin(); ByteInterval.getAddress())
            {
                uint64_t BlockOffset = EA - *ByteInterval.getAddress();
                gtirb::Offset Offset = gtirb::Offset(ByteInterval.getUUID(), BlockOffset);
                Padding[Offset] = Size;
            }
        }
    }
    Module.addAuxData<gtirb::schema::Padding>(std::move(Padding));
}

void buildComments(gtirb::Module &Module, souffle::SouffleProgram &Program, bool SelfDiagnose)
{
    std::map<gtirb::Offset, std::string> Comments;
    auto *data_access_pattern = Program.getRelation("data_access_pattern");
    if(data_access_pattern)
    {
        for(auto &Output : *data_access_pattern)
        {
            gtirb::Addr Ea;
            uint64_t Size, From;
            int64_t Multiplier;
            Output >> Ea >> Size >> Multiplier >> From;
            std::ostringstream NewComment;
            NewComment << "data_access(" << Size << ", " << Multiplier << ", " << std::hex << From
                       << std::dec << ")";
            updateComment(Module, Comments, Ea, NewComment.str());
        }
    }

    auto *preferred_data_access = Program.getRelation("preferred_data_access");
    if(preferred_data_access)
    {
        for(auto &Output : *preferred_data_access)
        {
            gtirb::Addr Ea;
            uint64_t Size, DataAccess;
            Output >> Ea >> Size >> DataAccess;
            std::ostringstream NewComment;
            NewComment << "preferred_data_access(" << Size << ", " << std::hex << DataAccess
                       << std::dec << ")";
            updateComment(Module, Comments, Ea, NewComment.str());
        }
    }

    auto *best_value_reg = Program.getRelation("best_value_reg");
    if(best_value_reg)
    {
        for(auto &Output : *best_value_reg)
        {
            gtirb::Addr Ea, EaOrigin;
            std::string Reg, Type;
            int64_t Multiplier, Offset;
            Output >> Ea >> Reg >> EaOrigin >> Multiplier >> Offset >> Type;
            std::ostringstream NewComment;
            NewComment << Reg << "=X*" << Multiplier << "+" << std::hex << Offset << std::dec
                       << " type(" << Type << ")";
            updateComment(Module, Comments, Ea, NewComment.str());
        }
    }

    auto *value_reg = Program.getRelation("value_reg");
    if(value_reg)
    {
        for(auto &Output : *value_reg)
        {
            gtirb::Addr Ea, Ea2;
            std::string Reg, Reg2;
            int64_t Multiplier, Offset;
            Output >> Ea >> Reg >> Ea2 >> Reg2 >> Multiplier >> Offset;
            std::ostringstream NewComment;
            NewComment << Reg << "=(" << Reg2 << "," << std::hex << Ea2 << std::dec << ")*"
                       << Multiplier << "+" << std::hex << Offset << std::dec;
            updateComment(Module, Comments, Ea, NewComment.str());
        }
    }

    auto *moved_label_class = Program.getRelation("moved_label_class");
    if(moved_label_class)
    {
        for(auto &Output : *moved_label_class)
        {
            gtirb::Addr Ea;
            uint64_t OpIndex;
            std::string Type;

            Output >> Ea >> OpIndex >> Type;
            std::ostringstream NewComment;
            NewComment << " moved label-" << Type;
            updateComment(Module, Comments, Ea, NewComment.str());
        }
    }

    auto *reg_def_use_def_used = Program.getRelation("reg_def_use.def_used");
    if(reg_def_use_def_used)
    {
        for(auto &Output : *reg_def_use_def_used)
        {
            gtirb::Addr EaUse, EaDef;
            uint64_t Index;
            std::string Reg;
            Output >> EaDef >> Reg >> EaUse >> Index;
            std::ostringstream NewComment;
            NewComment << "def(" << Reg << ", " << std::hex << EaDef << std::dec << ")";
            updateComment(Module, Comments, EaUse, NewComment.str());
        }
    }

    auto *missed_jump_table = Program.getRelation("missed_jump_table");
    if(missed_jump_table)
    {
        for(auto &Output : *missed_jump_table)
        {
            gtirb::Addr Ea;
            Output >> Ea;
            std::ostringstream NewComment;
            NewComment << "missed_jump_table";
            updateComment(Module, Comments, Ea, NewComment.str());
        }
    }

    auto *reg_has_base_image = Program.getRelation("reg_has_base_image");
    if(reg_has_base_image)
    {
        for(auto &Output : *reg_has_base_image)
        {
            gtirb::Addr Ea;
            std::string Reg;
            Output >> Ea >> Reg;
            std::ostringstream NewComment;
            NewComment << "hasImageBase(" << Reg << ")";
            updateComment(Module, Comments, Ea, NewComment.str());
        }
    }

    auto *reg_has_got = Program.getRelation("reg_has_got");
    if(reg_has_got)
    {
        for(auto &T : *reg_has_got)
        {
            gtirb::Addr EA;
            std::string Reg;
            T >> EA >> Reg;
            std::ostringstream Comment;
            Comment << "GOT(" << Reg << ")";
            updateComment(Module, Comments, EA, Comment.str());
        }
    }
    if(SelfDiagnose)
    {
        for(auto &Output : *Program.getRelation("false_positive"))
        {
            gtirb::Addr Ea;
            Output >> Ea;
            updateComment(Module, Comments, Ea, "false positive");
        }
        for(auto &Output : *Program.getRelation("false_negative"))
        {
            gtirb::Addr Ea;
            Output >> Ea;
            updateComment(Module, Comments, Ea, "false negative");
        }
        for(auto &Output : *Program.getRelation("bad_symbol_constant"))
        {
            gtirb::Addr Ea;
            uint64_t Index;
            Output >> Ea >> Index;
            std::ostringstream NewComment;
            NewComment << "bad_symbol_constant(" << Index << ")";
            updateComment(Module, Comments, Ea, NewComment.str());
        }
    }
    Module.addAuxData<gtirb::schema::Comments>(std::move(Comments));
}

void updateEntryPoint(gtirb::Module &module, souffle::SouffleProgram &Program)
{
    for(auto &output : *Program.getRelation("entry_point"))
    {
        gtirb::Addr ea;
        output >> ea;

        if(const auto it = module.findCodeBlocksAt(ea); !it.empty())
        {
            module.setEntryPoint(&*it.begin());
        }
    }

    if(module.getFileFormat() != gtirb::FileFormat::RAW && !module.getEntryPoint())
    {
        std::cerr << "WARNING: Failed to set module entry point.\n";
    }
}

void buildDynamicAuxdata(gtirb::Module &Module)
{
    auto DynamicEntries = Module.getAuxData<gtirb::schema::DynamicEntries>();
    if(DynamicEntries)
    {
        for(auto &[Key, Value] : *DynamicEntries)
        {
            if(Key == "INIT")
            {
                auto CB = Module.findCodeBlocksAt(gtirb::Addr(Value));
                if(CB.empty())
                {
                    std::cerr << "WARNING: No code block created at DT_INIT\n";
                }
                else
                {
                    gtirb::UUID UUID = CB.begin()->getUUID();
                    Module.addAuxData<gtirb::schema::ElfDynamicInit>(std::move(UUID));
                }
            }
            else if(Key == "FINI")
            {
                auto CB = Module.findCodeBlocksAt(gtirb::Addr(Value));
                if(CB.empty())
                {
                    std::cerr << "WARNING: No code block created at DT_FINI\n";
                    continue;
                }
                else
                {
                    gtirb::UUID UUID = CB.begin()->getUUID();
                    Module.addAuxData<gtirb::schema::ElfDynamicFini>(std::move(UUID));
                }
            }
        }
    }
}

void shiftThumbBlocks(gtirb::Module &Module)
{
    // Find thumb code blocks.
    std::vector<std::tuple<gtirb::CodeBlock *, uint64_t>> ThumbBlocks;
    for(auto &BI : Module.byte_intervals())
    {
        for(auto &CodeBlock : BI.code_blocks())
        {
            uint64_t Offset = CodeBlock.getOffset();
            if(Offset & 1)
            {
                ThumbBlocks.emplace_back(&CodeBlock, Offset);
            }
        }
    }
    // Shift thumb code blocks.
    for(auto [CodeBlock, Offset] : ThumbBlocks)
    {
        gtirb::ChangeStatus Status;
        gtirb::ByteInterval *BI = CodeBlock->getByteInterval();

        // Relocate the CodeBlock at the original offset less one.
        Status = BI->addBlock(Offset - 1, CodeBlock);
        if(Status != gtirb::ChangeStatus::Accepted)
        {
            std::cerr << "Failed to add thumb block: " << BI->getAddress() << "\n";
        }
    }
}

void buildArchInfo(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    if(Module.getISA() == gtirb::ISA::ARM)
    {
        // ArchInfo may have been extracted from the .ARM.attributes section.
        auto *ArchInfo0 = Module.getAuxData<gtirb::schema::ArchInfo>();
        if(!ArchInfo0)
        {
            // If the information is not found, see if the datalog inferred any
            // arch information.
            std::map<std::string, std::string> ArchInfo;
            for(auto &output : *Program.getRelation("inferred_arch_info"))
            {
                std::string Key;
                std::string Value;
                output >> Key >> Value;

                auto It = ArchInfo.find(Key);
                if(It != ArchInfo.end())
                {
                    std::cerr << "WARNING: Conflicting values for ArchInfo " << Key << ": "
                              << It->second << ", " << Value << "\n";
                }
                ArchInfo[Key] = Value;
            }

            if(ArchInfo.size() > 0)
            {
                Module.addAuxData<gtirb::schema::ArchInfo>(std::move(ArchInfo));
            }
        }
    }
}

void buildRiscvSpilledPcrelAnchors(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    Module.removeAuxData<gtirb::schema::RiscvDataflowPcrelAnchors>();
    if(auto Rows = Program.getRelation("riscv_spilled_pcrel_anchor"))
    {
        gtirb::schema::RiscvDataflowPcrelAnchors::Type Anchors;
        for(auto &Output : *Rows)
        {
            uint64_t High;
            Output >> High;
            Anchors.insert(High);
        }
        if(!Anchors.empty())
        {
            Module.addAuxData<gtirb::schema::RiscvDataflowPcrelAnchors>(std::move(Anchors));
        }
    }
}

// AUIPCs whose page --riscv-materialize-pages relocates as a whole.
std::set<uint64_t> riscvMaterializedHighs(souffle::SouffleProgram &Program)
{
    std::set<uint64_t> Highs;
    if(auto *Plan = Program.getRelation("riscv_mat_plan"))
    {
        for(auto &Output : *Plan)
        {
            uint64_t High;
            Output >> High;
            Highs.insert(High);
        }
    }
    return Highs;
}

void buildRiscvUnresolvedPcrelReferences(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    Module.removeAuxData<gtirb::schema::RiscvUnresolvedPcrelReferences>();
    if(auto UnresolvedPcrel = Program.getRelation("riscv_unresolved_pcrel_reference"))
    {
        gtirb::schema::RiscvUnresolvedPcrelReferences::Type References;
        auto Materialized = riscvMaterializedHighs(Program);
        for(auto &Output : *UnresolvedPcrel)
        {
            uint64_t High, Low;
            std::string Reason;
            Output >> High >> Low >> Reason;
            if(!Materialized.count(High))
                References.emplace_back(High, Low, Reason);
        }
        // A consumer that does not insert the ADDI must still refuse these.
        for(uint64_t High : Materialized)
            References.emplace_back(High, High, "materialized page");
        Module.addAuxData<gtirb::schema::RiscvUnresolvedPcrelReferences>(std::move(References));
    }
}

void removePreviousModuleContent(gtirb::Module &Module)
{
    for(auto &Bi : Module.byte_intervals())
    {
        std::vector<gtirb::CodeBlock *> CodeToRemove;
        for(auto &Block : Bi.code_blocks())
        {
            CodeToRemove.push_back(&Block);
        }
        for(auto Block : CodeToRemove)
        {
            Bi.removeBlock(Block);
        }
        std::vector<gtirb::DataBlock *> DataToRemove;
        for(auto &Block : Bi.data_blocks())
        {
            DataToRemove.push_back(&Block);
        }
        for(auto Block : DataToRemove)
        {
            Bi.removeBlock(Block);
        }
        std::vector<uint64_t> SymExprOffset;
        for(auto SymExpr : Bi.symbolic_expressions())
        {
            SymExprOffset.push_back(SymExpr.getOffset());
        }
        for(auto Offset : SymExprOffset)
        {
            Bi.removeSymbolicExpression(Offset);
        }
    }
}
// A register may carry an AUIPC value through a copy or spill/reload. Preserve
// exact relocation provenance for the printer, without authorizing inferred
// members of the same physical HI group through another symbol alias.
void buildRiscvRetainedPcrelAnchors(gtirb::Module &Module, souffle::SouffleProgram &Program)
{
    const auto *Arch = Module.getAuxData<gtirb::schema::ArchInfo>();
    if(Module.getFileFormat() != gtirb::FileFormat::ELF || !Arch
       || !Arch->count("ISA") || (Arch->at("ISA") != "RISCV32" && Arch->at("ISA") != "RISCV64"))
        return;
    std::set<gtirb::UUID> Proven;
    const auto *Relocs = Module.getAuxData<gtirb::schema::Relocations>();
    const auto *Sections = Module.getAuxData<gtirb::schema::ElfStaticRelocationSections>();
    if(Relocs && Sections && !Sections->empty())
    {
        std::map<uint64_t, uint64_t> SymbolAddresses;
        for(auto &Row : *Program.getRelation("riscv_retained_pcrel_symbol"))
        {
            uint64_t Index, Address;
            Row >> Index >> Address;
            SymbolAddresses.emplace(Index, Address);
        }
        std::map<uint64_t, std::set<uint64_t>> Targets;
        std::set<uint64_t> Conflicts;
        for(const auto &[EA, Type, Name, Addend, Index, Section, Format] : *Relocs)
        {
            if((Type == "PCREL_LO12_I" || Type == "PCREL_LO12_S")
               && Format == "RELA" && Sections->count(Section) && SymbolAddresses.count(Index))
                Targets[EA].insert(SymbolAddresses.at(Index) + Addend);
            else if(Type != "RELAX" && Type != "NONE")
                Conflicts.insert(EA);
        }
        std::map<gtirb::Addr, std::set<gtirb::UUID>> Anchors;
        std::set<gtirb::Addr> Unproven;
        for(auto SEE : Module.symbolic_expressions())
        {
            const auto *Low = std::get_if<gtirb::SymAddrConst>(&SEE.getSymbolicExpression());
            if(!Low || !Low->Attributes.count(gtirb::SymAttribute::PCREL)
               || !Low->Attributes.count(gtirb::SymAttribute::LO) || !Low->Sym
               || !Low->Sym->getAddress())
                continue;
            auto High = *Low->Sym->getAddress();
            Anchors[High].insert(Low->Sym->getUUID());
            auto Base = SEE.getByteInterval()->getAddress();
            auto EA = Base ? static_cast<uint64_t>(*Base) + SEE.getOffset() : 0;
            auto Witness = Targets.find(EA);
            if(!Base || Low->Offset || !Low->Sym->getReferent<gtirb::CodeBlock>()
               || Conflicts.count(EA) || Witness == Targets.end()
               || Witness->second != std::set<uint64_t>{static_cast<uint64_t>(High)})
                Unproven.insert(High);
        }
        for(const auto &[High, Symbols] : Anchors)
            if(!Unproven.count(High))
                Proven.insert(Symbols.begin(), Symbols.end());
    }
    Module.addAuxData<gtirb::schema::RiscvRetainedPcrelAnchors>(std::move(Proven));
}

void disassembleModule(gtirb::Context &Context, gtirb::Module &Module,
                       souffle::SouffleProgram &Program, bool SelfDiagnose,
                       const PlainDataWords &PlainWords)
{
    removeSectionSymbols(Context, Module);
    removeEntryPoint(Module);
    removePreviousModuleContent(Module);
    buildInferredSymbols(Context, Module, Program);
    buildSymbolForwarding(Context, Module, Program);
    buildCodeBlocks(Context, Module, Program);
    buildLiveRegisters(Module, Program);
    buildDataBlocks(Context, Module, Program, PlainWords);
    buildAlignments(Module, Program);
    buildCodeSymbolicInformation(Module, Program);
    buildCfiDirectives(Module, Program);
    buildSehTable(Module, Program);
    expandSymbolForwarding(Module, Program);
    buildFunctions(Module, Program);
    // This should be done after creating all the symbols.
    connectSymbolsToBlocks(Context, Module, Program);
    resolveArm64CfiLsdaSymbols(Context, Module, Program);
    // These functions should not create additional symbols.
    buildCFG(Context, Module, Program);
    completeArm64PageReferences(Module);
    buildPadding(Module, Program);
    buildComments(Module, Program, SelfDiagnose);
    buildDynamicAuxdata(Module);
    updateEntryPoint(Module, Program);
    removeSymbolVersionsFromNames(Module);
    buildArchInfo(Module, Program);
    buildRiscvUnresolvedPcrelReferences(Module, Program);
    buildRiscvSpilledPcrelAnchors(Module, Program);
    buildRiscvRetainedPcrelAnchors(Module, Program);
    if(Module.getISA() == gtirb::ISA::ARM)
    {
        shiftThumbBlocks(Module);
    }
}

PlainDataWords checkAmbiguousDataPointers(AnalysisPassResult &Result,
                                         souffle::SouffleProgram &Program,
                                         bool AllowAmbiguousDataPointers)
{
    // Group by original object (or section for anonymous data), rather than
    // printing thousands of words from a large table. Keep a deterministic
    // first example and count so diagnostics remain useful on real binaries.
    using WordsByOwner = std::map<std::string, std::set<std::tuple<uint64_t, uint64_t, uint64_t>>>;
    WordsByOwner Objects, Unaligned;
    PlainDataWords PlainWords;
    for(auto &Output : *Program.getRelation("ambiguous_data_pointer"))
    {
        uint64_t EA, Size, Value;
        std::string Source;
        Output >> EA >> Size >> Value >> Source;
        auto &Group = AllowAmbiguousDataPointers && Size && EA % Size ? Unaligned : Objects;
        Group[Source].emplace(EA, Size, Value);
    }
    for(const auto &[Name, Words] : Unaligned)
    {
        for(const auto &[EA, Size, Value] : Words)
        {
            PlainWords.emplace(gtirb::Addr(EA), Size);
            std::stringstream Warning;
            Warning << "Keeping ambiguous data pointer guess as plain data. Unaligned word at 0x"
                    << std::hex << EA << " (" << std::dec << Size << " bytes, value 0x"
                    << std::hex << Value << ", source " << Name << ").";
            Result.Warnings.push_back(Warning.str());
        }
    }
    if(Objects.empty())
        return PlainWords;

    std::stringstream Message;
    Message << (AllowAmbiguousDataPointers ? "Allowing" : "Refusing")
            << " ambiguous data pointers without relocation evidence. "
            << "These words may be integer data; relayout can corrupt them.\n";
    for(const auto &[Name, Words] : Objects)
    {
        auto [EA, Size, Value] = *Words.begin();
        Message << "\t" << Name << ": " << Words.size() << " word(s); first at 0x" << std::hex
                << EA << " (" << std::dec << Size << " bytes, value 0x" << std::hex << Value
                << std::dec << ")\n";
    }
    Message << "Use a PIE input, or link with --emit-relocs and retain its static relocation "
               "tables. --allow-ambiguous-data-pointers explicitly keeps the legacy guesses "
               "at the risk of changing program data.";
    // --ignore-errors is deliberately not an opt-in to this unsafe policy.
    auto &Messages = AllowAmbiguousDataPointers ? Result.Warnings : Result.Errors;
    Messages.push_back(Message.str());
    return PlainWords;
}

// A LUI constant that equals an address of the program, with nothing that shows
// which of the two it is. Never decided in silence: refused, or kept as an
// address with a warning that names every site.
void checkRiscvAmbiguousAbsolutes(AnalysisPassResult &Result, souffle::SouffleProgram &Program,
                                  bool AllowAmbiguousDataPointers)
{
    // Relations of (upper half, lower half, value[, name]): one warning for each site.
    auto Report = [&](const char *Relation, const char *Text, bool HasName) {
        std::map<std::tuple<uint64_t, uint64_t, uint64_t>, std::string> Sites;
        for(auto &Output : *Program.getRelation(Relation))
        {
            uint64_t High, Low, Value;
            std::string Name;
            Output >> High >> Low >> Value;
            if(HasName)
                Output >> Name;
            auto [It, New] = Sites.try_emplace({High, Low, Value}, Name);
            if(!New && Name < It->second)
                It->second = Name;
        }
        for(const auto &[Site, Name] : Sites)
        {
            auto [High, Low, Value] = Site;
            std::stringstream Warning;
            Warning << Text << ": 0x" << std::hex << High << " with low half at 0x" << Low
                    << " (value 0x" << Value << (HasName ? ", " : "") << Name << ").";
            Result.Warnings.push_back(Warning.str());
        }
    };
    if(!Program.getRelation("riscv_ambiguous_absolute"))
        return;
    Report("riscv_name_only_absolute",
           "LUI constant kept as an address only because a name is at its value", true);
    Report("riscv_medlow_absolute",
           "LUI constant kept as an address only because no compiled function reaches data with AUIPC",
           false);
    Report("riscv_numeric_absolute", "LUI constant kept as a number although it equals an address",
           false);
    std::map<std::tuple<uint64_t, uint64_t, uint64_t>, uint64_t> Boundaries;
    for(auto &Output : *Program.getRelation("riscv_unproven_boundary"))
    {
        uint64_t High, Low, Value, Compare;
        Output >> High >> Low >> Value >> Compare;
        auto [It, New] = Boundaries.try_emplace({High, Low, Value}, Compare);
        if(!New)
            It->second = std::min(It->second, Compare);
    }
    for(auto [Site, Compare] : Boundaries)
    {
        auto [High, Low, Value] = Site;
        std::stringstream Warning;
        Warning << "section boundary taken as the start of the next section without proof: 0x"
                << std::hex << High << " with low half at 0x" << Low << " (value 0x" << Value
                << ", compared at 0x" << Compare << ").";
        Result.Warnings.push_back(Warning.str());
    }
    auto *Ambiguous = Program.getRelation("riscv_ambiguous_absolute");
    if(Ambiguous->size() == 0)
        return;
    std::set<std::tuple<uint64_t, uint64_t, uint64_t>> Sites;
    for(auto &Output : *Ambiguous)
    {
        uint64_t High, Low, Value;
        Output >> High >> Low >> Value;
        Sites.emplace(High, Low, Value);
    }
    std::stringstream Message;
    Message << (AllowAmbiguousDataPointers ? "Allowing" : "Refusing")
            << " ambiguous LUI constants without address evidence. "
            << "These values may be numbers; relayout would change them.\n";
    for(auto [High, Low, Value] : Sites)
        Message << "\tambiguous LUI constant at 0x" << std::hex << High << " with low half at 0x"
                << Low << " (value 0x" << Value << ")\n";
    Message << "Link with --emit-relocs and retain the static relocation tables, or build with "
               "-mcmodel=medany. --allow-ambiguous-data-pointers keeps them as addresses.";
    auto &Messages = AllowAmbiguousDataPointers ? Result.Warnings : Result.Errors;
    Messages.push_back(Message.str());
}

// A table of 32-bit distances to objects in another section whose end is not
// proven. Never decided in silence: refused, or guessed with a named warning.
void checkRiscvRelativeDataTables(AnalysisPassResult &Result, souffle::SouffleProgram &Program,
                                  bool AllowAmbiguousDataPointers)
{
    if(auto *Switches = Program.getRelation("riscv_unrecognized_switch"))
    {
        std::set<std::pair<uint64_t, uint64_t>> Sites;
        for(auto &Output : *Switches)
        {
            uint64_t Jump, Table;
            Output >> Jump >> Table;
            Sites.emplace(Jump, Table);
        }
        for(auto [Jump, Table] : Sites)
        {
            std::stringstream Text;
            Text << "unrecognized RISC-V switch at 0x" << std::hex << Jump << " with table 0x" << Table
                 << ": its entries stay numbers and its targets are unknown.";
            auto &Messages = AllowAmbiguousDataPointers ? Result.Warnings : Result.Errors;
            Messages.push_back(Text.str());
        }
    }
    if(auto *Ends = Program.getRelation("riscv_unproven_jump_table_end"))
    {
        std::map<std::pair<uint64_t, uint64_t>, uint64_t> Sites;
        for(auto &Output : *Ends)
        {
            uint64_t Jump, Table, Entry;
            Output >> Jump >> Table >> Entry;
            auto [It, New] = Sites.try_emplace({Jump, Table}, Entry);
            if(!New)
                It->second = std::min(It->second, Entry);
        }
        for(auto [Site, Entry] : Sites)
        {
            std::stringstream Text;
            Text << "jump table at 0x" << std::hex << Site.second << " read by the switch at 0x"
                 << Site.first << ": end not proven, the bound holds on some paths only. Entries from 0x"
                 << Entry << " on are guessed.";
            Result.Warnings.push_back(Text.str());
        }
    }
    auto *Unproven = Program.getRelation("riscv_unproven_relative_data_table");
    if(!Unproven || Unproven->size() == 0)
        return;
    std::map<uint64_t, std::pair<std::set<uint64_t>, std::set<uint64_t>>> Tables;
    for(auto &Output : *Unproven)
    {
        uint64_t Table, Load, Entry;
        Output >> Table >> Load >> Entry;
        Tables[Table].first.insert(Load);
        Tables[Table].second.insert(Entry);
    }
    std::stringstream Message;
    Message << (AllowAmbiguousDataPointers ? "Guessing" : "Refusing")
            << " the end of relative data tables that point into another section.\n";
    for(const auto &[Table, Sites] : Tables)
        Message << "\trelative data table at 0x" << std::hex << Table << " read at 0x"
                << *Sites.first.begin() << ": " << std::dec << Sites.second.size()
                << " possible entries into another section, end not proven\n";
    Message << "Link with --emit-relocs and retain the static relocation tables. "
               "--allow-ambiguous-data-pointers takes every word that decodes as an entry.";
    auto &Messages = AllowAmbiguousDataPointers ? Result.Warnings : Result.Errors;
    Messages.push_back(Message.str());
}

// A spilled-AUIPC pair that remains numeric cannot survive relayout. This is
// fatal (and is not waived by --ignore-errors or by the ambiguous-data-pointer
// override) so the numeric fallback can never pass silently again.
void checkRiscvSpilledAuipcEscapes(AnalysisPassResult &Result,
                                   souffle::SouffleProgram &Program)
{
    if(auto *Refusals = Program.getRelation("riscv_mat_refusal"))
    {
        for(auto &Output : *Refusals)
        {
            uint64_t High;
            std::string Reason;
            Output >> High >> Reason;
            std::stringstream Error;
            Error << "refusing RISC-V page materialization at 0x" << std::hex << High << ": "
                  << Reason << ".";
            Result.Errors.push_back(Error.str());
        }
    }
    auto *Escapes = Program.getRelation("riscv_spilled_auipc_escape");
    if(!Escapes || Escapes->size() == 0)
        return;
    auto Materialized = riscvMaterializedHighs(Program);
    for(auto &Output : *Escapes)
    {
        uint64_t High, Low;
        std::string Reason;
        Output >> High >> Low >> Reason;
        if(Materialized.count(High))
            continue;
        std::stringstream Error;
        Error << "refusing RISC-V lift: AUIPC at 0x" << std::hex << High
              << " reaches the data access at 0x" << Low
              << " through a stack spill but neither half is symbolic (" << Reason
              << ").";
        Result.Errors.push_back(Error.str());
    }
}

// Page materialization (riscv_materialized_pages.dl). Give each planned
// AUIPC "%pcrel_hi(B+(Page-B))", where B starts the block holding the target,
// make every low half anchored at it numeric, and export the AUIPC so the
// rewriter appends "addi rd,rd,%pcrel_lo". Refuse instead of mixing a numeric
// low half with a paired one.
void materializeRiscvPages(gtirb::Context &Context, gtirb::Module &Module,
                           souffle::SouffleProgram &Program, AnalysisPassResult &Result)
{
    struct Plan
    {
        uint64_t Page = 0, Dest = 0;
        unsigned Tier = 0;
        std::set<uint64_t> Members;
        std::map<uint64_t, uint64_t> Ignored;
        std::set<std::string> Reasons;
        std::set<uint64_t> Certain;
    };
    std::map<uint64_t, Plan> Plans;
    auto *PlanRows = Program.getRelation("riscv_mat_plan");
    if(!PlanRows || PlanRows->size() == 0)
        return;
    for(auto &Row : *PlanRows)
    {
        uint64_t High, Tier;
        Plan P;
        Row >> High >> P.Page >> P.Dest >> Tier;
        P.Tier = static_cast<unsigned>(Tier);
        Plans[High] = P;
    }
    std::map<uint64_t, std::pair<std::string, int64_t>> GotSymbols;
    std::map<uint64_t, uint64_t> GotLocal;
    for(auto &Row : *Program.getRelation("riscv_mat_got"))
    {
        uint64_t High;
        std::string Name;
        int64_t Addend;
        Row >> High >> Name >> Addend;
        GotSymbols[High] = {Name, Addend};
    }
    for(auto &Row : *Program.getRelation("riscv_mat_got_local"))
    {
        uint64_t High, Target;
        Row >> High >> Target;
        GotLocal[High] = Target;
    }
    for(auto &Row : *Program.getRelation("riscv_mat_member"))
    {
        uint64_t High, Low;
        Row >> High >> Low;
        Plans[High].Members.insert(Low);
    }
    for(auto &Row : *Program.getRelation("riscv_mat_ignored"))
    {
        uint64_t High, Low, Dest;
        Row >> High >> Low >> Dest;
        Plans[High].Ignored[Low] = Dest;
    }
    for(auto &Row : *Program.getRelation("riscv_mat_certain"))
    {
        uint64_t High, Low, Dest;
        Row >> High >> Low >> Dest;
        if(auto It = Plans.find(High); It != Plans.end())
            It->second.Certain.insert(Low);
    }
    for(const char *Name : {"riscv_spilled_auipc_escape", "riscv_unresolved_pcrel_reference"})
    {
        for(auto &Row : *Program.getRelation(Name))
        {
            uint64_t High, Low;
            std::string Reason;
            Row >> High >> Low >> Reason;
            if(auto It = Plans.find(High); It != Plans.end())
                It->second.Reasons.insert(Reason);
        }
    }
    for(auto &Row : *Program.getRelation("riscv_legacy_numeric_code_conflict"))
    {
        uint64_t High;
        Row >> High;
        if(auto It = Plans.find(High); It != Plans.end())
            It->second.Reasons.insert("unproved legacy relocation");
    }

    // Every code expression, keyed by address, and every LO keyed by its anchor.
    struct Site
    {
        gtirb::ByteInterval *Interval;
        uint64_t Offset; // interval offset (address in LowsByAnchor)
    };
    std::multimap<uint64_t, Site> Sites;
    std::multimap<uint64_t, Site> LowsByAnchor;
    for(auto &Interval : Module.byte_intervals())
    {
        auto Base = Interval.getAddress();
        if(!Base || !Interval.getSection()
           || !Interval.getSection()->isFlagSet(gtirb::SectionFlag::Executable))
            continue;
        for(auto Element : Interval.symbolic_expressions())
        {
            uint64_t EA = static_cast<uint64_t>(*Base) + Element.getOffset();
            const auto &Expression = Element.getSymbolicExpression();
            Sites.emplace(EA, Site{&Interval, Element.getOffset()});
            if(const auto *Low = std::get_if<gtirb::SymAddrConst>(&Expression);
               Low && Low->Attributes.count(gtirb::SymAttribute::LO) && Low->Sym->getAddress())
                LowsByAnchor.emplace(static_cast<uint64_t>(*Low->Sym->getAddress()),
                                     Site{&Interval, EA});
        }
    }
    auto SitesIn = [&](uint64_t EA) {
        return std::make_pair(Sites.lower_bound(EA), Sites.lower_bound(EA + 4));
    };

    std::vector<std::string> Refusals;
    for(auto &[High, P] : Plans)
    {
        auto Refuse = [&, High = High](const std::string &Why) {
            std::stringstream Error;
            Error << "refusing RISC-V page materialization at 0x" << std::hex << High << ": "
                  << Why << ".";
            Refusals.push_back(Error.str());
        };
        auto Lows = LowsByAnchor.equal_range(High);
        for(auto It = Lows.first; It != Lows.second; ++It)
        {
            if(!P.Members.count(It->second.Offset))
            {
                std::stringstream Why;
                Why << "paired low half at 0x" << std::hex << It->second.Offset
                    << " completes another address";
                Refuse(Why.str());
            }
        }
        for(uint64_t Low : P.Members)
        {
            // RV expressions start at the instruction (a low may be compressed).
            auto [Begin, End] = Sites.equal_range(Low);
            for(auto It = Begin; It != End; ++It)
            {
                const auto *Expr = std::get_if<gtirb::SymAddrConst>(
                    It->second.Interval->getSymbolicExpression(It->second.Offset));
                auto Anchor = Expr && Expr->Sym->getAddress()
                                  ? static_cast<uint64_t>(*Expr->Sym->getAddress())
                                  : 0;
                if(!Expr || !Expr->Attributes.count(gtirb::SymAttribute::LO)
                   || !Plans.count(Anchor))
                {
                    std::stringstream Why;
                    Why << "low half at 0x" << std::hex << Low << " keeps an expression";
                    if(Expr)
                        Why << " of " << Expr->Sym->getName() << " at 0x" << Anchor;
                    Refuse(Why.str());
                }
            }
        }
    }
    if(!Refusals.empty())
    {
        Result.Errors.insert(Result.Errors.end(), Refusals.begin(), Refusals.end());
        return;
    }

    // A page whose pair names the target keeps the pair's symbol.
    std::map<uint64_t, gtirb::SymAddrConst> Paired;
    for(auto &Row : *Program.getRelation("riscv_mat_pair"))
    {
        uint64_t High;
        Row >> High;
        auto Site = Sites.find(High);
        if(!Plans.count(High) || Site == Sites.end())
            continue;
        if(auto *Expr = std::get_if<gtirb::SymAddrConst>(
               Site->second.Interval->getSymbolicExpression(Site->second.Offset)))
            Paired.emplace(High, *Expr);
    }

    // Strip every expression on a planned AUIPC and every LO anchored at one.
    auto *Sizes = Module.getAuxData<gtirb::schema::SymbolicExpressionSizes>();
    std::set<std::pair<gtirb::ByteInterval *, uint64_t>> Stripped;
    for(auto &[High, P] : Plans)
    {
        auto Lows = LowsByAnchor.equal_range(High);
        for(auto It = Lows.first; It != Lows.second; ++It)
        {
            auto Base = static_cast<uint64_t>(*It->second.Interval->getAddress());
            Stripped.emplace(It->second.Interval, It->second.Offset - Base);
        }
        auto [Begin, End] = SitesIn(High);
        for(auto S = Begin; S != End; ++S)
            Stripped.emplace(S->second.Interval, S->second.Offset);
    }
    for(auto [Interval, Offset] : Stripped)
    {
        Interval->removeSymbolicExpression(Offset);
        if(Sizes)
            Sizes->erase(gtirb::Offset(Interval->getUUID(), Offset));
    }
    gtirb::schema::RiscvMaterializedPcrelPages::Type Exported;
    auto *Anchors = Module.getAuxData<gtirb::schema::RiscvDataflowPcrelAnchors>();
    for(auto &[High, P] : Plans)
    {
        auto Code = Module.findCodeBlocksOn(gtirb::Addr(High));
        gtirb::Symbol *Symbol = nullptr;
        uint64_t TargetAddr = P.Dest;
        int64_t Addend = 0;
        gtirb::SymAttributeSet Attributes{gtirb::SymAttribute::PCREL, gtirb::SymAttribute::HI};
        if(auto Pair = Paired.find(High); Pair != Paired.end())
        {
            Symbol = Pair->second.Sym;
            Attributes = Pair->second.Attributes;
            if(!Attributes.count(gtirb::SymAttribute::GOT))
                Addend = Pair->second.Offset + static_cast<int64_t>(P.Page - P.Dest);
        }
        else if(auto Got = GotSymbols.find(High); Got != GotSymbols.end())
        {
            // %got_pcrel_hi(symbol): the consumer adds page - slot after the ADDI.
            std::vector<gtirb::Symbol *> Named;
            // GTIRB names drop the symbol version that the relocation fact keeps.
            for(auto &Candidate : Module.findSymbols(stripSymbolVersion(Got->second.first)))
                Named.push_back(&Candidate);
            Symbol = Named.size() == 1 && Got->second.second == 0 ? Named.front() : nullptr;
            Attributes = {gtirb::SymAttribute::GOT};
        }
        else if(auto Local = GotLocal.find(High); Local != GotLocal.end())
        {
            for(auto &Candidate : Module.findSymbols(gtirb::Addr(Local->second)))
                if(!Candidate.getAtEnd() && !Symbol)
                    Symbol = &Candidate;
            Attributes = {gtirb::SymAttribute::GOT};
        }
        else
        {
            // The block holding the target keeps its bytes verbatim.
            gtirb::DataBlock *DataTarget = nullptr;
            gtirb::CodeBlock *CodeTarget = nullptr;
            for(auto &Block : Module.findDataBlocksOn(gtirb::Addr(P.Dest)))
                DataTarget = &Block;
            for(auto &Block : Module.findCodeBlocksAt(gtirb::Addr(P.Dest)))
                CodeTarget = &Block;
            if(DataTarget || CodeTarget)
            {
                TargetAddr =
                    CodeTarget ? P.Dest : static_cast<uint64_t>(*DataTarget->getAddress());
                for(auto &Candidate :
                    CodeTarget ? Module.findSymbols(*CodeTarget) : Module.findSymbols(*DataTarget))
                    if(!Candidate.getAtEnd() && !Symbol)
                        Symbol = &Candidate;
                if(!Symbol)
                {
                    std::stringstream Name;
                    Name << ".L_rvmat_" << std::hex << TargetAddr;
                    Symbol = CodeTarget ? Module.addSymbol(Context, CodeTarget, Name.str())
                                        : Module.addSymbol(Context, DataTarget, Name.str());
                }
                Addend = static_cast<int64_t>(P.Page - TargetAddr);
            }
        }
        if(!Symbol || Code.empty())
        {
            std::stringstream Error;
            Error << "refusing RISC-V page materialization at 0x" << std::hex << High
                  << ": no unique symbol names target 0x" << P.Dest << ".";
            Result.Errors.push_back(Error.str());
            return;
        }
        auto &Block = *Code.begin();
        auto *Interval = Block.getByteInterval();
        uint64_t Offset = High - static_cast<uint64_t>(*Interval->getAddress());
        Interval->addSymbolicExpression<gtirb::SymAddrConst>(Offset, Addend, Symbol, Attributes);
        if(Sizes)
            (*Sizes)[gtirb::Offset(Interval->getUUID(), Offset)] = 4;
        if(Anchors)
            Anchors->erase(High);
        Exported[High] = P.Dest;

        std::stringstream Warning;
        // For a GOT page, print the page's offset from the slot the consumer adds back.
        if(Attributes.count(gtirb::SymAttribute::GOT))
            Addend = static_cast<int64_t>(P.Page - P.Dest);
        Warning << "materialized RISC-V AUIPC page at 0x" << std::hex << High << ": target 0x"
                << P.Dest << " (tier " << std::dec << P.Tier << "), page 0x" << std::hex << P.Page
                << " = " << Symbol->getName() << (Attributes.count(gtirb::SymAttribute::GOT) ? "@GOT" : "")
                << (Addend < 0 ? "-0x" : "+0x") << (Addend < 0 ? -Addend : Addend) << "; lows";
        for(uint64_t Low : P.Members)
            Warning << " 0x" << Low;
        if(!P.Ignored.empty())
        {
            Warning << "; ignored";
            for(auto [Low, Dest] : P.Ignored)
                Warning << " 0x" << Low << "->0x" << Dest;
        }
        Warning << "; replaces:";
        for(auto &Reason : P.Reasons)
            Warning << " " << Reason << ";";
        if(!P.Certain.empty())
            Warning << " target certain by 0x" << *P.Certain.begin() << ";";
        Result.Warnings.push_back(Warning.str());
    }
    Module.addAuxData<gtirb::schema::RiscvMaterializedPcrelPages>(std::move(Exported));
}

// Inspect the final emission, after materialization has replaced any paired HI.
// The register that holds a copy of the page gets a new value with the AUIPC; a
// numeric low half would add the old displacement to it.
void checkRiscvPageCopies(AnalysisPassResult &Result, gtirb::Module &Module,
                         souffle::SouffleProgram &Program)
{
    auto *Rows = Program.getRelation("riscv_page_copy_low");
    if(!Rows)
        return;
    auto Materialized = riscvMaterializedHighs(Program);
    auto ExpressionAt = [&](uint64_t EA) -> const gtirb::SymbolicExpression * {
        for(auto &Interval : Module.findByteIntervalsOn(gtirb::Addr(EA)))
            if(auto *E = Interval.getSymbolicExpression(EA - static_cast<uint64_t>(*Interval.getAddress())))
                return E;
        return nullptr;
    };
    for(auto &Row : *Rows)
    {
        uint64_t High, Low;
        Row >> High >> Low;
        if(Materialized.count(High) || ExpressionAt(Low))
            continue;
        auto *E = ExpressionAt(High);
        auto *H = E ? std::get_if<gtirb::SymAddrConst>(E) : nullptr;
        if(!H || !H->Attributes.count(gtirb::SymAttribute::PCREL)
              || !H->Attributes.count(gtirb::SymAttribute::HI))
            continue;
        std::stringstream Error;
        Error << "refusing RISC-V lift: copied AUIPC page at 0x" << std::hex << High
              << " reaches numeric low at 0x" << Low << "; relayout would change the page.";
        Result.Errors.push_back(Error.str());
    }
}

void checkAmbiguousPageUses(AnalysisPassResult &Result, souffle::SouffleProgram &Program,
                            bool AllowAmbiguousDataPointers)
{
    auto *Uses = Program.getRelation("ambiguous_page_use");
    if(!Uses || Uses->size() == 0)
        return;
    std::stringstream Message;
    Message << (AllowAmbiguousDataPointers ? "Allowing" : "Refusing")
            << " ambiguous AArch64 page offsets without relocation evidence. Both an ADRP page "
               "and another value reach the base register:\n";
    for(auto &Output : *Uses)
    {
        uint64_t EA, Page;
        Output >> EA >> Page;
        Message << "\t0x" << std::hex << EA << " (page 0x" << Page << ")\n";
    }
    Message << "Link with --emit-relocs, or use --allow-ambiguous-data-pointers to treat them as "
               "page offsets at the risk of changing the program.";
    auto &Messages = AllowAmbiguousDataPointers ? Result.Warnings : Result.Errors;
    Messages.push_back(Message.str());
}

// Validate the constructed IR as well as the Datalog export. This remains
// fatal under --ignore-errors: an override must never leave numeric operands.
void checkRiscvOutsideGuesses(AnalysisPassResult &Result, gtirb::Module &Module,
                            souffle::SouffleProgram &Program)
{
    auto *Guesses = Program.getRelation("riscv_outside_guess");
    if(!Guesses || Guesses->size() == 0)
        return;
    using Pair = std::pair<uint64_t, uint64_t>;
    using Sites = std::set<std::pair<uint64_t, std::string>>;
    std::map<Pair, Sites> Waived, Errors;
    for(auto &Row : *Program.getRelation("riscv_outside_guess_warning"))
    {
        uint64_t High, Low, EA;
        std::string Reason;
        Row >> High >> Low >> EA >> Reason;
        Waived[{High, Low}].emplace(EA, Reason);
    }
    for(auto &Row : *Program.getRelation("riscv_outside_guess_emission_error"))
    {
        uint64_t High, Low, EA;
        std::string Reason;
        Row >> High >> Low >> EA >> Reason;
        Errors[{High, Low}].emplace(EA, Reason);
    }
    auto ExpressionAt = [&](uint64_t EA) -> const gtirb::SymAddrConst * {
        const gtirb::SymAddrConst *Found = nullptr;
        for(auto &Interval : Module.findByteIntervalsOn(gtirb::Addr(EA)))
        {
            auto Offset = EA - static_cast<uint64_t>(*Interval.getAddress());
            auto *Expression = Interval.getSymbolicExpression(Offset);
            auto *Sizes = Module.getAuxData<gtirb::schema::SymbolicExpressionSizes>();
            auto Key = gtirb::Offset(Interval.getUUID(), Offset);
            if(!Expression || !Sizes || !Sizes->count(Key) || Sizes->at(Key) != 4 || Found)
                return nullptr;
            Found = std::get_if<gtirb::SymAddrConst>(Expression);
            if(!Found)
                return nullptr;
        }
        return Found;
    };
    for(auto &Row : *Guesses)
    {
        uint64_t High, Low, Index, Target, Begin, End;
        std::string Section, Name;
        Row >> High >> Low >> Index >> Target >> Begin >> End >> Section >> Name;
        Pair Key{High, Low};
        int64_t Addend = static_cast<int64_t>(Target - Begin);
        auto *H = ExpressionAt(High);
        auto *L = ExpressionAt(Low);
        auto *Data = H && H->Sym ? H->Sym->getReferent<gtirb::DataBlock>() : nullptr;
        auto *Code = L && L->Sym ? L->Sym->getReferent<gtirb::CodeBlock>() : nullptr;
        auto *Interval = Data ? Data->getByteInterval() : nullptr;
        std::stringstream LowName;
        LowName << ".L_pcrel_" << std::hex << High;
        bool Valid = H && L && Data && Code && Interval
                     && H->Attributes == gtirb::SymAttributeSet{gtirb::SymAttribute::PCREL,
                                                               gtirb::SymAttribute::HI}
                     && L->Attributes == gtirb::SymAttributeSet{gtirb::SymAttribute::PCREL,
                                                               gtirb::SymAttribute::LO}
                     && H->Offset == Addend && L->Offset == 0
                     && H->Sym->getName() == Name && L->Sym->getName() == LowName.str()
                     && !H->Sym->getAtEnd() && !L->Sym->getAtEnd()
                     && Data->getAddress() == gtirb::Addr(Begin)
                     && Code->getAddress() == gtirb::Addr(High) && Code->getSize() >= 4
                     && Interval->getAddress() == gtirb::Addr(Begin)
                     && Interval->getSize() == End - Begin
                     && Interval->getSection() && Interval->getSection()->getName() == Section
                     && !Module.findCodeBlocksOn(gtirb::Addr(Low)).empty();
        if(!Valid)
            Errors[Key].emplace(High, "constructed IR does not retain the intended HI/LO pair and interval");
        if(Waived[Key].empty())
            Errors[Key].emplace(High, "missing waived proof evidence");
        if(!Errors[Key].empty())
        {
            std::stringstream Error;
            Error << "invalid RISC-V outside-section override at HI 0x" << std::hex << High
                  << " -> LO 0x" << Low << "; refusing numeric relocation fallback:";
            for(const auto &[EA, Reason] : Errors[Key])
                Error << " 0x" << EA << " (" << Reason << ")";
            Result.Errors.push_back(Error.str());
            continue;
        }
        std::stringstream Warning;
        Warning << "Guessing RISC-V outside-section data base at HI 0x" << std::hex << High
                << " -> LO 0x" << Low << ": original 0x" << Target << " = " << Section
                << "[0x" << Begin << ",0x" << End << ") start + 0x" << Addend
                << " (0x" << Target - End << " past end); emitting " << Name << " + 0x"
                << Addend << " with --allow-ambiguous-data-pointers. Assumptions: adjacent "
                   "HI/LO execute together and all derived data accesses move with this "
                   "byte interval. Waived proof sites:";
        for(const auto &[EA, Reason] : Waived[Key])
            Warning << " 0x" << EA << " (" << Reason << ")";
        Warning << ". Wrong section/provenance or changed internal offsets can silently "
                   "corrupt data or crash.";
        Result.Warnings.push_back(Warning.str());
    }
}

void performSanityChecks(AnalysisPassResult &Result, souffle::SouffleProgram &Program,
                         bool selfDiagnose, bool ignoreErrors)
{
    std::list<std::string> &Messages = ignoreErrors ? Result.Warnings : Result.Errors;
    if(auto Overrides = Program.getRelation("riscv_legacy_override_warning"))
    {
        using Pair = std::pair<uint64_t, uint64_t>;
        std::map<Pair, std::set<std::pair<uint64_t, std::string>>> Escapes;
        auto Materialized = riscvMaterializedHighs(Program);
        for(auto &Output : *Overrides)
        {
            uint64_t High, Low, Address;
            std::string Reason;
            Output >> High >> Low >> Address >> Reason;
            if(!Materialized.count(High)) // its register holds the relocated page wherever it goes
                Escapes[{High, Low}].emplace(Address, Reason);
        }
        for(const auto &[Endpoints, Sites] : Escapes)
        {
            std::stringstream Warning;
            Warning << "Allowing unproved RISC-V legacy relocation at HI 0x" << std::hex
                    << Endpoints.first << " -> LO 0x" << Endpoints.second
                    << " with --allow-ambiguous-data-pointers; escape(s):";
            for(const auto &[Address, Reason] : Sites)
                Warning << " 0x" << Address << " (" << Reason << ")";
            Warning << ". Relayout may change an escaping raw upper value.";
            Result.Warnings.push_back(Warning.str());
        }
    }
    // This is a relocation safety conflict, not an optional sanity warning.
    if(auto Conflicts = Program.getRelation("riscv_legacy_numeric_code_conflict"))
    {
        auto Materialized = riscvMaterializedHighs(Program);
        for(auto &Output : *Conflicts)
        {
            uint64_t High, Low, Address;
            Output >> High >> Low >> Address;
            if(Materialized.count(High))
                continue;
            std::stringstream Error;
            Error << "unproved RISC-V legacy relocation at 0x" << std::hex << High
                  << " -> 0x" << Low << " (numeric operand 0x" << Address << ")"
                  << "; refusing numeric relocation fallback."
                  << " --allow-ambiguous-data-pointers can override raw-upper escapes only.";
            Result.Errors.push_back(Error.str());
        }
    }
    if(selfDiagnose)
    {
        Result.Warnings.push_back(
            "Perfoming self diagnose (this will only give the right results if "
            "the target program contains all the relocation information)");
        auto falsePositives = Program.getRelation("false_positive");
        if(falsePositives->size() > 0)
        {
            std::stringstream ErrMsg;
            ErrMsg << "False positives: " << falsePositives->size();
            Messages.push_back(ErrMsg.str());
        }
        auto falseNegatives = Program.getRelation("false_negative");
        if(falseNegatives->size() > 0)
        {
            std::stringstream ErrMsg;
            ErrMsg << "False negatives: " << falseNegatives->size();
            Messages.push_back(ErrMsg.str());
        }
        auto badSymbolCnt = Program.getRelation("bad_symbol_constant");
        if(badSymbolCnt->size() > 0)
        {
            std::stringstream ErrMsg;
            ErrMsg << "Bad symbol constants: " << badSymbolCnt->size();
            Messages.push_back(ErrMsg.str());
        }
    }
    auto blockOverlap = Program.getRelation("block_still_overlap");
    for(auto &output : *blockOverlap)
    {
        std::stringstream ErrMsg;
        uint64_t Block1, Block2, Size1, Size2;
        std::string BlockKind1, BlockKind2;
        output >> Block1 >> BlockKind1 >> Size1 >> Block2 >> BlockKind2 >> Size2;
        ErrMsg << "The following code blocks have equal points and remain overlapping: \n"
               << "\t" << BlockKind1 << " at 0x" << std::hex << Block1 << ", " << std::dec << Size1
               << " bytes\n"
               << "\t" << BlockKind2 << " at 0x" << std::hex << Block2 << ", " << std::dec << Size2
               << " bytes\n"
               << "\n\tTo select one of the blocks, re-run ddisasm with hints, e.g.:\n"
               << "\t$ printf 'disassembly.known_block\\t0x" << std::hex << Block1 << "\\t"
               << BlockKind1 << "\\t" << std::dec << Size1 << "\\thint\\n' >> hints.csv\n"
               << "\t$ ddisasm --hints ./hints.csv [...]\n";
        Messages.push_back(ErrMsg.str());
    }

    auto intervalScheduleTie = Program.getRelation("interval_schedule_tie");
    for(auto &output : *intervalScheduleTie)
    {
        std::stringstream WarnMsg;
        uint64_t StartA, BlockA, SizeA, StartB, BlockB, SizeB;
        std::string BlockKindA, BlockKindB;
        output >> BlockA >> BlockKindA >> SizeA >> BlockB >> BlockKindB >> SizeB;
        WarnMsg << "The following block intervals have equal weights (interval scheduling): \n"
                << "\t" << BlockKindA << " at 0x" << std::hex << BlockA << ", " << std::dec << SizeA
                << " bytes (selected)\n"
                << "\t" << BlockKindB << " at 0x" << std::hex << BlockB << ", " << std::dec << SizeB
                << " bytes (not selected)\n"
                << "\n\tTo select the other block, re-run ddisasm with hints, e.g.:\n"
                << "\t$ printf 'disassembly.known_block\\t0x" << std::hex << BlockB << "\\t"
                << BlockKindB << "\\t" << std::dec << SizeB << "\\thint\\n' >> hints.csv\n"
                << "\t$ ddisasm --hints ./hints.csv [...]\n";
        Result.Warnings.push_back(WarnMsg.str());
    }

    auto MissingWeight = Program.getRelation("missing_weight");
    for(auto &Output : *MissingWeight)
    {
        std::stringstream ErrorMsg;
        std::string Missing;
        Output >> Missing;
        ErrorMsg << "Missing Weight:" << Missing << std::endl;
        Messages.push_back(ErrorMsg.str());
    }

    if(auto UnresolvedPcrel = Program.getRelation("riscv_unresolved_pcrel_reference"))
    {
        auto Materialized = riscvMaterializedHighs(Program);
        for(auto &Output : *UnresolvedPcrel)
        {
            uint64_t High, Low;
            std::string Reason;
            Output >> High >> Low >> Reason;
            if(Materialized.count(High))
                continue;
            std::stringstream WarnMsg;
            WarnMsg << "unresolved RISC-V AUIPC pair at 0x" << std::hex << High
                    << " -> 0x" << Low << " (" << Reason << "). "
                    << "Retained numeric operands may not survive relayout.";
            Result.Warnings.push_back(WarnMsg.str());
        }
    }

    auto UnexpectedNegativeWeight = Program.getRelation("unexpected_negative_heuristic_weight");
    for(auto &Output : *UnexpectedNegativeWeight)
    {
        std::stringstream WarnMsg;
        std::string Heuristic;
        int64_t Weight;
        Output >> Heuristic >> Weight;
        WarnMsg << Heuristic << " was assigned a negative weight " << Weight
                << " but it is designed as a positive heuristic.\n"
                << "Positive heuristics are only computed for unresolved blocks "
                << "but will not cause blocks to become unresolved." << std::endl;
        Result.Warnings.push_back(WarnMsg.str());
    }
}
