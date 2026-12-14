# Response DTOs (`eu.starsong.ghidra.dto`)

## Overview
Immutable data-transfer objects constructed from Ghidra DB entities inside EDT read transactions.

## Interface
<details>
<summary>Expand interface (21 items)</summary>

- [AddressContextDto.java:AddressContextDto] public record(address, addressSpace, symbol, function, data, instruction, comment, eolComment, xrefsTo, xrefsFrom); method isEmpty()
- [CallPathDto.java:CallPathDto] public record(found, depth, maxDepth, from, to, path, visited, reason)
- [ClassDto.java:ClassDto] public record(name, namespace, simpleName); static fromQualifiedName(qualifiedName)
- [DataDto.java:DataDto] public record(address, label, dataType, value, length, isDefined, comment); static from(Data)
- [DataTypeSummaryDto.java:DataTypeSummaryDto] public record(name, displayName, category, length, kind, numComponents, numValues); static from(DataType)
- [DecompileResultDto.java:DecompileResultDto] public record(functionName, functionAddress, decompilation, success, errorMessage, style, syntaxTree, addressMap); static factories success(...), failure(...), rich(...)
- [DisassemblyInstructionDto.java:DisassemblyInstructionDto] public record(address, bytes, mnemonic, operands); static from(Instruction, Program)
- [EnumDto.java:EnumDto] public record(name, path, category, length, numValues, values); static from(Enum); nested public record EnumValueDto(name, value)
- [FunctionDto.java:FunctionDto] public record(name, address, signature, returnType, callingConvention, isExternal, isThunk, parameters, comment); static from(Function); nested public record ParameterDto(name, dataType, ordinal, storage) with static from(Parameter)
- [FunctionSummaryDto.java:FunctionSummaryDto] public record(name, address, signature, returnType, isExternal, isThunk, parameterCount); static from(Function)
- [MemoryBlockDto.java:MemoryBlockDto] public record(name, start, end, size, isRead, isWrite, isExecute, isVolatile, isInitialized, sourceType, comment); static from(MemoryBlock); method permissions()
- [ProjectDto.java:ProjectDto] public record(name, location, projectPath, rootPath, fileCount, folderCount)
- [ProjectFileDto.java:ProjectFileDto] public record(name, path, type, contentType, isProgram, isOpen, fileId, version, modificationTime); static folder(name, path)
- [ScalarMatchDto.java:ScalarMatchDto] public record(address, value, hexValue, bitLength, signed, operandIndex, instruction, inFunction, inFunctionAddress, toFunction, toFunctionAddress); static hex(long)
- [StructDto.java:StructDto] public record(name, path, size, numFields, category, description, fields); static from(Structure)
- [StructFieldDto.java:StructFieldDto] public record(name, offset, length, type, typePath, comment); static from(DataTypeComponent)
- [StructSummaryDto.java:StructSummaryDto] public record(name, path, size, numFields, category, description); static from(Structure)
- [SymbolDto.java:SymbolDto] public record(name, address, type, isPrimary, isExternal, isGlobal, source); static from(Symbol); methods isFunction(), isLabel()
- [UnionDto.java:UnionDto] public record(name, path, category, length, numComponents, fields); static from(Union); nested public record UnionFieldDto(name, type, typePath, length, comment)
- [VariableDto.java:VariableDto] public record(name, address, type, dataType, function); static factories global(...), local(...)
- [XrefDto.java:XrefDto] public record(fromAddress, toAddress, refType, isPrimary, fromFunction, fromFunctionAddress, toFunction, toFunctionAddress); static from(Reference, Program)

</details>

## Invariants
<details>
<summary>Expand invariants (19 items)</summary>

- [AddressContextDto.java:isEmpty] Returns true iff symbol, function, data, and instruction are all null
- [ClassDto.java:fromQualifiedName] Splits on last '.'; defaults namespace to "default" and simpleName to qualifiedName when no '.' is present
- [DataDto.java:from] Returns null for null input; catches Throwable on primarySymbol.getName(true) (degrading to "<unresolved>") and Exception on data.getValue() (degrading to "<unable to read>"); defaults missing dataType to "undefined" and reads EOL comment
- [DataTypeSummaryDto.java:from] Returns null for null input; maps kind to "struct", "enum", "union", or "other", populating numComponents only for struct/union and numValues only for enum
- [DecompileResultDto.java:success] Sets success=true with null errorMessage/style/syntaxTree/addressMap; failure(...) sets success=false and decompilation=null; rich(...) sets success=true and errorMessage=null
- [DisassemblyInstructionDto.java:from] Encodes instruction bytes as uppercase hex using HEX_DIGITS lookup table, falling back to "" if memory read throws; joins operands with ", "
- [EnumDto.java:from] Returns null for null input; preserves e.getNames() order
- [FunctionDto.java:from] Returns null for null input; uses fully-qualified name via fn.getName(true) and defaults null returnType/Parameter dataType to "undefined"
- [FunctionSummaryDto.java:from] Returns null for null input; uses fn.getName(true) and defaults null returnType to "undefined"
- [MemoryBlockDto.java:from] Returns null for null input; permissions() formats fixed 3-char "rwx" string with '-' for unset bits
- [ProjectFileDto.java:folder] Sets type="folder" and all file-specific fields (contentType, isProgram, isOpen, fileId, version, modificationTime) to null
- [ScalarMatchDto.java:hex] Formats negative values as "-0x<unsigned hex>" and non-negative values as "0x<hex>"
- [StructDto.java:from] Returns null for null input; defaults null description to ""
- [StructFieldDto.java:from] Returns null for null input; defaults null fieldName and comment to ""
- [StructSummaryDto.java:from] Returns null for null input; defaults null description to ""
- [SymbolDto.java:from] Returns null for null input; uses sym.getName(true); isFunction() checks "Function".equals(type) and isLabel() checks "Label".equals(type)
- [UnionDto.java:from] Returns null for null input; defaults null fieldName and comment to ""
- [VariableDto.java:global] Sets type="global" and function=null; local(...) sets type to "parameter" when isParameter is true else "local"
- [XrefDto.java:from] Returns null for null input; resolves containing functions via getFunctionContaining using f.getName(true) when program is non-null, leaving function fields null otherwise

</details>

## Side Effects
- None

## Verification
- Run: `mvn test`
