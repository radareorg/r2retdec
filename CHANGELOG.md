# Changelog

## dev

* Fixed bundled RetDec wide-string builds with current libc++, including Termux Clang 21.
* Added string literal annotations with storage addresses in bundled builds.
* Fixed whole-binary analysis of AArch64 code using two-lane 64-bit vector operands.

## v0.5.0

* Ported the console plugin to radare2 6.2.6 and newer and the optional Iaito plugin to Qt 6.
* Restored builds of the bundled RetDec 5.0 with current CMake and isolated its Capstone from radare2's copy.
* Updated bundled Authenticode parsing to use the OpenSSL ASN.1 accessors.
* Restored console output, analysis import, and the standalone decompilation script.
* Added controls for RetDec output sections and annotations for analyzed variables and function references.
* Added basic-block import and export, and improved export of function comments and types.
* Added a Windows x64 build and smoke test, and fixed the macOS r2pm build when Homebrew GNU Make is present.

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
