# SPDX-License-Identifier: GPL-2.0
obj-$(CONFIG_SAMPLE_ZAPOS) += zapos_test.o zapos_livepatch.o
# zapos_test's forging replacement needs ext4's allocation context.
CFLAGS_zapos_test.o += -I$(srctree)/fs/ext4
