TARGET_COMPILE ?= aarch64-linux-gnu-
KP_DIR ?= ../KernelPatch

CC := $(TARGET_COMPILE)gcc
LD := $(TARGET_COMPILE)ld

CFLAGS := \
	-I$(KP_DIR)/kpm/include \
	-I$(KP_DIR)/kpm/include/linux \
	-I$(KP_DIR)/kernel/include \
	-I$(KP_DIR)/kernel/patch/include \
	-I$(KP_DIR)/kernel/linux/include \
	-nostdinc -fno-pic -fno-pie -fno-stack-protector \
	-fno-asynchronous-unwind-tables -fno-common -Os -Wall -D__KPM__

all: spoof_kpm.kpm

spoof_kpm.o: spoof_kpm.c
	$(CC) $(CFLAGS) -c $< -o $@

spoof_kpm.kpm: spoof_kpm.o
	$(LD) -r -o $@ $<

clean:
	rm -f *.o *.kpm
