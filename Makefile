TARGET_COMPILE ?= aarch64-linux-gnu-
KP_DIR ?= ../KernelPatch

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld
OBJCOPY := $(TARGET_COMPILE)objcopy

# Daftar path include yang lengkap untuk KPM
INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

# Tambahkan -D__KPM__ untuk mendefinisikan modul KPM
CFLAGS := $(INCLUDE_FLAGS) -nostdinc -fno-pic -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables -fno-common -Os -Wall -D__KPM__

all: spoof_kpm.kpm

spoof_kpm.o: spoof_kpm.c
	$(CC) $(CFLAGS) -c $< -o $@

spoof_kpm.elf: spoof_kpm.o
	$(LD) -r -o $@ $<

spoof_kpm.kpm: spoof_kpm.elf
	$(OBJCOPY) -O binary $< $@
