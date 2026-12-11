CMAKE ?= cmake
R2 ?= r2
BUILD_DIR ?= build
JOBS ?= 4
PLUGDIR ?= $(shell $(R2) -H R2_USER_PLUGINS)
CMAKE_ARGS ?=

.PHONY: all configure install uninstall clean mrproper help asan

all: configure
	$(CMAKE) --build "$(BUILD_DIR)" --parallel $(JOBS)

configure:
	$(CMAKE) -S . -B "$(BUILD_DIR)" -DRADARE2_INSTALL_PLUGDIR="$(PLUGDIR)" $(CMAKE_ARGS)

install: all
	$(CMAKE) --install "$(BUILD_DIR)"

uninstall:
	@test -f "$(BUILD_DIR)/install_manifest.txt"
	@while IFS= read -r path || [ -n "$$path" ]; do rm -f -- "$(DESTDIR)$$path" || exit; done < "$(BUILD_DIR)/install_manifest.txt"

clean:
	$(CMAKE) --build "$(BUILD_DIR)" --target clean

mrproper:
	$(CMAKE) -E rm -rf "$(BUILD_DIR)"

help: configure
	$(CMAKE) --build "$(BUILD_DIR)" --target help

asan:
	$(MAKE) BUILD_DIR="$(BUILD_DIR)-asan" CMAKE_ARGS='$(CMAKE_ARGS) -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_FLAGS="-fsanitize=address" -DCMAKE_MODULE_LINKER_FLAGS="-fsanitize=address"'
