CC      ?= gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=gnu11 -D_GNU_SOURCE
LDFLAGS ?= -lnl-tiny -lpthread

SRCS := r3g-capd.c slab_pool.c bpf_filter.c nl80211_ctrl.c ieee80211_parse.c inject.c http_rpc.c
OBJS := $(SRCS:.c=.o)
TARGET := r3g-capd

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c r3g_capd.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean
