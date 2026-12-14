# Raw Image DataType (`eu.starsong.ghidra.datatype`)

## Overview
Custom Ghidra `DataType` and format/dimension settings definitions for rendering raw pixel buffers in listings.

## Interface
<details>
<summary>Expand interface (10 items)</summary>

- [RawImageDataType.java:RawImageDataType] public class RawImageDataType extends BuiltIn implements Dynamic, Resource with constructors RawImageDataType() and RawImageDataType(DataTypeManager)
- [RawImageDataType.java:getBuiltInSettingsDefinitions] returns [RawImageWidthSettingsDefinition.DEF, RawImageHeightSettingsDefinition.DEF, RawImageFormatSettingsDefinition.DEF]
- [RawImageDataType.java:getValue] decodes MemBuffer bytes per settings into RawDataImage (BufferedImage + "png" fileType) or null; getValueClass returns DataImage.class
- [RawImageDataType.java:getRepresentation] returns "<RawImage: configure width/height>" or "<RawImage WxH Format>"
- [RawImageDataType.java:getMnemonic/getDefaultLabelPrefix/getLength/canSpecifyLength/getReplacementBaseType/clone] mnemonic "RawImage", label prefix "IMG", getLength()=-1, getLength(buf, maxLength)=maxLength, canSpecifyLength()=false, getReplacementBaseType()=this, clone(dtm)
- [RawImageDataType.java:computeBytesPerRow/decodeImage/RawDataImage] package-private helpers computeBytesPerRow, decodeImage, decodeRGB565, decodeRGB888, decodeARGB8888, decodeRGB332, decodeARGB4444, decodeGrayscale, and static RawDataImage extends DataImage
- [RawImageDimensionSettingsDefinition.java:RawImageDimensionSettingsDefinition] package-private abstract NumberSettingsDefinition base for dimension settings (getMaxValue, allowNegativeValue, isHexModePreferred, getValue, setValue, hasValue, getName, getStorageKey, getDescription, clear, copySetting)
- [RawImageWidthSettingsDefinition.java:RawImageWidthSettingsDefinition] public singleton DEF with storageKey "raw_image_width", displayName "Image Width"
- [RawImageHeightSettingsDefinition.java:RawImageHeightSettingsDefinition] public singleton DEF with storageKey "raw_image_height", displayName "Image Height"
- [RawImageFormatSettingsDefinition.java:RawImageFormatSettingsDefinition] public singleton DEF (EnumSettingsDefinition) with storageKey "raw_image_format", displayName "Pixel Format", constants RGB565=0, RGB888=1, ARGB8888=2, RGB332=3, ARGB4444=4, GRAY_1BPP=5, GRAY_2BPP=6, GRAY_4BPP=7, GRAY_8BPP=8, and static helpers getBytesPerPixel/getBitsPerPixel/getFormatName

</details>

## Invariants
<details>
<summary>Expand invariants (7 items)</summary>

- [RawImageDataType.java:getLength/canSpecifyLength] Dynamic DataType invariant: getLength() returns -1, canSpecifyLength() returns false, and getLength(buf, maxLength) returns maxLength
- [RawImageDataType.java:getValue] returns null when width <= 0 or height <= 0, when truncated height <= 0, or when format is unknown (decodeImage returns null)
- [RawImageDataType.java:getValue] if bytesPerRow * height > length, clamps totalBytes = length and reduces height = totalBytes / bytesPerRow; stops reading MemBuffer on MemoryAccessException
- [RawImageDataType.java:computeBytesPerRow] row stride is ceiling division (width * getBitsPerPixel(format) + 7) / 8 bytes (byte-aligned rows)
- [RawImageDataType.java:decodeRGB565/decodeARGB4444/decodeGrayscale] multi-byte 16-bit formats (RGB565, ARGB4444) read big-endian; sub-byte grayscale (1/2/4 bpp) unpacks MSB-first within each byte and scales to 0..255; all decoders output TYPE_INT_ARGB
- [RawImageDimensionSettingsDefinition.java:MAX_VALUE/allowNegativeValue/getValue/hasValue] dimensions disallow negative values, cap at 0xFFFF (65535), prefer decimal (isHexModePreferred()=false), default to 0 when settings is null/unset, and treat 0 as unset (hasValue checks != 0)
- [RawImageFormatSettingsDefinition.java:getChoice/getDisplayChoice/getFormatName/getBytesPerPixel/getBitsPerPixel] null/unset settings and out-of-range format indices fall back to RGB565 (choice 0, 2 bytes/16 bits per pixel) in getChoice/getDisplayChoice/getFormatName/getBytesPerPixel/getBitsPerPixel (note: getValueString indexes CHOICES[getChoice(settings)] directly)

</details>

## Side Effects
- [RawImageDataType.java:getValue] logs a warning via Msg.warn when bytesPerRow * height exceeds available length
- [RawImageDimensionSettingsDefinition.java:setValue/clear/copySetting] mutates Settings via setLong/clearSetting (setting value 0 clears the key)
- [RawImageFormatSettingsDefinition.java:setChoice/clear/copySetting] mutates Settings via setLong/clearSetting
- [RawImageDataType.java:decodeImage] allocates and writes pixel ARGB values into a BufferedImage via setRGB

## Verification
- Run: `mvn test`
