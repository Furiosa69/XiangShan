CONFIG ?= DefaultConfig
GSIM ?= 0
EMU_THREADS ?= 8
EMU_TRACE ?=
STING_JOBS ?= 8
STING_CONFIG ?= fault-injection

ifeq ($(GSIM),1)
STING_BACKEND := gsim
STING_TARGET := gsim
STING_EMU_THREADS := 1
ifneq (,$(filter $(EMU_TRACE),vcd VCD))
$(error GSIM only supports FST waveform. Use EMU_TRACE=fst or omit EMU_TRACE)
endif
else ifeq ($(GSIM),0)
STING_BACKEND := verilator
STING_TARGET := emu
STING_EMU_THREADS := $(EMU_THREADS)
else
$(error GSIM must be 0 or 1)
endif

STING_WORKSPACE := $(CURDIR)/build/sting-builds/$(STING_BACKEND)-$(shell cat /proc/sys/kernel/random/uuid)

.PHONY: emu
emu:
	python3 scripts/sting/debug.py check-resources --config $(STING_CONFIG) --jobs $(STING_JOBS)
	python3 scripts/sting/debug.py prepare --workspace "$(STING_WORKSPACE)" --config $(STING_CONFIG) --dut-config "$(CONFIG)" --trace-format "$(EMU_TRACE)" --backend $(STING_BACKEND)
	NOOP_HOME="$(STING_WORKSPACE)" $(MAKE) -C "$(STING_WORKSPACE)" $(STING_TARGET) CONFIG="$(CONFIG)" GSIM=$(GSIM) EMU_THREADS=$(STING_EMU_THREADS) EMU_TRACE="$(EMU_TRACE)" -j$(STING_JOBS)
	python3 scripts/sting/debug.py seal --workspace "$(STING_WORKSPACE)"
