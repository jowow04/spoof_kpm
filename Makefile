TARGET_COMPILE ?= aarch64-linux-gnu-
KP_DIR ?= ./KernelPatch

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

# ================================================================
# TRACK_OWNER_ID — key untuk FD tracking di KPM.
# Menentukan "fd ini milik siapa" agar spoof buffer
# (/proc/version, /proc/uptime, /system/build.prop, dll)
# tidak bocor lintas proses.
#
# Default: ((int)(current->tgid)) — process ID utama Linux, portable
#          di semua kernel Linux (field tgid ada sejak 2.6).
#
# Override via command line:
#   make TRACK_OWNER_ID='((int)current_uid())'        # fallback lama
#   make TRACK_OWNER_ID='((int)(current->pid))'       # per-thread
#   make TRACK_OWNER_ID='((int)current_tgid())'       # jika SDK expose ini
#
# Jika build gagal dengan error seperti:
#   - 'current' undeclared
#   - 'struct task_struct' has no member named 'tgid'
# maka SDK Anda tidak expose `current`/`task_struct`. Override ke
# `((int)current_uid())` (fallback) atau cari helper SDK yang cocok.
# ================================================================
TRACK_OWNER_ID ?= ((int)(current->tgid))

CFLAGS := $(INCLUDE_FLAGS) \
          -nostdinc -mcmodel=large -fno-pic -fno-pie \
          -fno-stack-protector -fno-asynchronous-unwind-tables \
          -fno-unwind-tables -fno-builtin -fno-common \
          -Os -Wall -D__KPM__ \
          -DTRACK_OWNER_ID_OVERRIDE='$(TRACK_OWNER_ID)'

all: spoof_kpm.kpm

spoof_kpm.o: spoof_kpm.c
	$(CC) $(CFLAGS) -c $< -o $@

spoof_kpm.kpm: spoof_kpm.o
	$(LD) -r -o $@ $<

clean:
	rm -f *.o *.kpm
