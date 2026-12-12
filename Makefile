CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11 -D_GNU_SOURCE
LDFLAGS ?=
TARGET ?= build/rootctl
SRCS = src/sha256.c src/config.c src/server.c

.PHONY: all clean test host

all: $(TARGET)

$(TARGET): $(SRCS) src/*.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDFLAGS)

# 本机（x86）版本，用于测试和本地验证
host:
	$(MAKE) CC=cc TARGET=build/rootctl-host all

# Android arm64 静态版本
android:
	$(MAKE) CC=aarch64-linux-gnu-gcc CFLAGS="-O2 -Wall -std=gnu11 -D_GNU_SOURCE -static" TARGET=module/bin/rootctl all

clean:
	rm -rf build module/bin/rootctl module/system
