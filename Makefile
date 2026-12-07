TARGET_COMPILE ?= aarch64-linux-gnu-
KP_DIR ?= ../KernelPatch

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld
OBJCOPY := $(TARGET_COMPILE)objcopy

# KUNCI UTAMA: Tambahkan -I$(KP_DIR)/kernel agar folder 'uapi' ditemukan
CFLAGS := -I$(KP_DIR)/kernel -I$(KP_DIR)/kernel/include -nostdinc -fno-pic -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables -fno-common -Os -Wall

all: spoof_kpm.kpm

spoof_kpm.o: spoof_kpm.c
	$(CC) $(CFLAGS) -c $< -o $@

spoof_kpm.elf: spoof_kpm.o
	$(LD) -r -o $@ $<

spoof_kpm.kpm: spoof_kpm.elf
	$(OBJCOPY) -O binary $< $@
