TARGET_COMPILE ?= aarch64-linux-gnu-
KP_DIR ?= ../KernelPatch
KP_INC := $(KP_DIR)/kernel/include

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld
OBJCOPY := $(TARGET_COMPILE)objcopy

# TAMBAHAN: -I$(KP_DIR) untuk mengatasi error uapi/scdefs.h
CFLAGS := -I$(KP_DIR) -I$(KP_INC) -I$(KP_INC)/linux -nostdinc -fno-pic -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables -fno-common -Os -Wall

all: spoof_kpm.kpm

spoof_kpm.o: spoof_kpm.c
	$(CC) $(CFLAGS) -c $< -o $@

spoof_kpm.elf: spoof_kpm.o
	$(LD) -r -o $@ $<

spoof_kpm.kpm: spoof_kpm.elf
	$(OBJCOPY) -O binary $< $@
