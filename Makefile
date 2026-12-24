ifndef KP_DIR
  ifneq ($(wildcard KernelPatch/kernel/include/kpmodule.h),)
    KP_DIR := KernelPatch
  else
    KP_DIR := ../KernelPatch
  endif
endif

TARGET_COMPILE ?= aarch64-linux-gnu-

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld
READELF := $(TARGET_COMPILE)readelf

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

override CFLAGS := $(INCLUDE_FLAGS) \
	-nostdinc -ffreestanding -mcmodel=large -fno-pic -fno-pie -fno-plt \
	-mno-outline-atomics -fno-stack-protector \
	-fno-asynchronous-unwind-tables -fno-unwind-tables \
	-fno-builtin -fno-common -O2 -Wall -D__KPM__

# =====================================================================
# TRACK_OWNER_ID (opsional)
#
# Default kosong: KPM memakai fallback ((int)current_uid())
# (sudah pasti kompilasi di SDK KernelPatch karena struct task_struct
#  hanya opaque/stub, sehingga current->tgid / current->pid tidak bisa
#  di-dereference langsung).
#
# Jika SDK kamu menyediakan helper sendiri, override saat build:
#   make TRACK_OWNER_ID='((int)my_current_tgid())'
# =====================================================================
ifneq ($(TRACK_OWNER_ID),)
override CFLAGS += -DTRACK_OWNER_ID_OVERRIDE='$(TRACK_OWNER_ID)'
endif

all: spoof_kpm.kpm

spoof_kpm.o: spoof_kpm.c
	$(CC) $(CFLAGS) -c $< -o $@

spoof_kpm.kpm: spoof_kpm.o
	$(LD) -r -o $@ $<
	@$(READELF) -r $@ | grep -E 'CALL26|JUMP26' | head -n 20 || true

clean:
	rm -f *.o *.kpm
