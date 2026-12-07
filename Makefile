# Makefile untuk KPM
TARGET_COMPILE ?= aarch64-linux-gnu-
KP_DIR ?= ../KernelPatch

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld
OBJCOPY := $(TARGET_COMPILE)objcopy

# Cukup gunakan satu path include
CFLAGS := -I$(KP_DIR)/kpm/include \
          -nostdinc -fno-pic -fno-pie -fno-stack-protector \
          -fno-asynchronous-unwind-tables -fno-common -Os \
          -Wall -Wno-unused-function -Wno-unused-variable

all: spoof_kpm.kpm

spoof_kpm.o: spoof_kpm.c
	$(CC) $(CFLAGS) -c $< -o $@

spoof_kpm.elf: spoof_kpm.o
	$(LD) -r -o $@ $<

spoof_kpm.kpm: spoof_kpm.elf
	$(OBJCOPY) -O binary $< $@

clean:
	rm -f *.o *.elf *.kpm
