# Changelog

## dev

## v0.5.0

* Ported the console plugin to radare2 6.2.6 and newer and the optional Iaito plugin to Qt 6.
* Bundled upstream RetDec commit `94505857` with fixes made after v5.0, including updated LLVM and Visual Studio 2022 compatibility.
* Restored builds with current CMake and OpenSSL and isolated RetDec's Capstone from radare2's copy.
* Restored console output, analysis import, and the standalone decompilation script.
* Added controls for RetDec output sections and annotations for functions, variables, and string literal addresses.
* Added basic-block import and export, and improved export of function comments and types.
* Added a Windows x64 build and smoke test, fixed the macOS `r2pm` build, and restored Termux builds and AArch64 whole-binary analysis.

## v0.2 (2020-08-18)

* Enhancement: The plugin can use system RetDec if build option specified ([#19](https://github.com/avast/retdec-r2plugin/issues/19)).
* Enhancement: Provided output caching ([#13](https://github.com/avast/retdec-r2plugin/issues/13))
* Enhancement: New command `pdza` to import data from RetDec ([#10](https://github.com/avast/retdec-r2plugin/issues/10)).
* Changed license to MIT.
* RetDec is included as library.

## v0.1.2 (2020-05-30)

* Required Radare2 version >= 4.5.0.
* RetDec is searched in PATH.
* Build of Cutter plugin no longer requires path to the Cutter repo.
* Updated bundled RetDec to v4.0.
* Added support for Windows ([#14](https://github.com/avast/retdec-r2plugin/issues/14)).

## v0.1.1 (2020-02-14)

* Plugin registered in R2 Package Manager ([#5](https://github.com/avast/retdec-r2plugin/issues/5)).

## v0.1 (2020-02-07)

* Initial version.
