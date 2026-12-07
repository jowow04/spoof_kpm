TARGET_COMPILE ?= aarch64-linux-gnu-
KP_DIR ?= ../KernelPatch

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld
OBJCOPY := $(TARGET_COMPILE)objcopy

# TAMBAHAN PENTING: -D__KPM__ dan path include yang lengkap
CFLAGS := -I$(KP_DIR)/kpm/include -I$(KP_DIR)/kpm/include/linux -nostdinc -fno-pic -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables -fno-common -Os -Wall -D__KPM__

all: spoof_kpm.kpm

spoof_kpm.o: spoof_kpm.c
	$(CC) $(CFLAGS) -c $< -o $@

spoof_kpm.elf: spoof_kpm.o
	$(LD) -r -o $@ $<

spoof_kpm.kpm: spoof_kpm.elf
	$(OBJCOPY) -O binary $< $@
