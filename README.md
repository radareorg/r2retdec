# r2retdec

r2retdec integrates the [RetDec](https://github.com/avast/retdec) decompiler into radare2. It bundles upstream RetDec commit [`94505857`](https://github.com/avast/retdec/commit/9450585772e6f1c18e5f0b2ad5518a18d6bce71e), which includes fixes made after v5.0.

RetDec handles 32-bit x86, ARM, MIPS, PIC32, and PowerPC, and 64-bit x86-64 and AArch64. Open a local binary in radare2, analyze it with `aaa`, and seek to a function before running `pdz`.

| Command | Result |
| --- | --- |
| `pdz` | Decompiled C for the current function |
| `pdzj` | JSON with decompiled code and annotations |
| `pdzo` | Decompiled code with addresses |
| `pdz*` | radare2 commands that add decompiled code as comments |
| `pdza [start-end]` | Analyze a range and import functions. Defaults to the current function or a range starting at the seek address. |
| `pdzaa` | Analyze the entire binary and import functions |
| `pdzab` | Import basic blocks from RetDec into functions without an existing graph |
| `pdze` | Show the directory used for decompilation output |
| `pdz?` | Show command help |

Set `DEC_SAVE_DIR` to an existing directory to keep the generated JSON and logs there. The default is the system temporary directory.

Rename an analyzed argument or local with `afvn new_name old_name` at the function, then run `pdz` again. Use `afv` to list the variable names known to radare2.

Set `retdec.header`, `retdec.prototypes`, `retdec.sections`, or `retdec.metadata` to `false` with `e` to hide parts of the output. For example, `e retdec.metadata=false` hides the trailing decompilation summary.

## Install with r2pm

```sh
r2pm -U
r2pm -i r2retdec
```

## Build from source

Use radare2 6.2.6 or newer with its matching headers and libraries, a C++17 compiler, CMake 3.28 or newer, Git, and Python 3. The bundled build also needs OpenSSL and zlib development files. On Unix it uses GNU Make, Autoconf, Automake, and Libtool to build YARA. LLVM makes the initial build take several minutes.

On Debian or Ubuntu:

```sh
sudo apt install build-essential cmake pkg-config git python3 autoconf automake libtool libssl-dev zlib1g-dev
```

On macOS with Homebrew:

```sh
brew install cmake pkgconf autoconf automake libtool openssl@3
```

On Termux, install the build tools and the POSIX semaphore library used by bundled YARA.

```sh
pkg install radare2 clang cmake git python pkg-config make autoconf automake libtool openssl libandroid-posix-semaphore
```

On Windows, use an MSVC developer shell and the radare2 Windows SDK that matches the plugin's target architecture. For an x64 build, extract the `radare2-<version>-w64.zip` release, add its `bin` to `PATH`, and point CMake at that SDK.

```powershell
cmake -S . -B build -A x64 -DRADARE_INSTALL_PATH=C:/path/to/radare2 -DOPENSSL_ROOT_DIR=C:/path/to/openssl
cmake --build build --config Release
cmake --install build --config Release --prefix C:/path/to/staging
```

Build and install into the user plugin directory:

```sh
make install
r2 -q -c 'pdz?' -
```

Or configure the same destination directly with CMake:

```sh
cmake -S . -B build -DRADARE2_INSTALL_PLUGDIR="$(r2 -H R2_USER_PLUGINS)"
cmake --build build --parallel 4
cmake --install build
```

For a custom radare2 installation, set `PKG_CONFIG_PATH` to its `lib/pkgconfig` directory on Unix or pass `-DRADARE_INSTALL_PATH=/path/to/radare2`. Use `-DBUILD_BUNDLED_RETDEC=OFF -Dretdec_DIR=/path/to/share/retdec/cmake` to link an existing RetDec 5.0 installation. Use `-DBUILD_IAITO_PLUGIN=ON` for the optional Qt 6 Iaito plugin and `-DR2PLUGIN_DOC=ON` to build Doxygen documentation.

If `pdz?` is missing after installation, run radare2 with `R2_DEBUG=1` to see which plugin paths it checks. Rebuild the plugin against the installed radare2 whenever its plugin ABI changes.

The optional Python wrapper uses `r2pipe` and writes the selected function to a C file.

```sh
python3 scripts/run-r2-decompilation.py ./binary -s 0x1000 -o function.c
```

## License

Copyright (c) 2019 Avast Software. See [LICENSE](LICENSE) and [LICENSE-THIRD-PARTY](LICENSE-THIRD-PARTY).
