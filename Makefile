# Network Simulator build file
CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11 -D_DEFAULT_SOURCE
LDFLAGS = -pthread

BINARIES = router end_device switch hub

.PHONY: all clean run-clean

all: $(BINARIES)

router: router.c common.h
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

end_device: end_device.c common.h
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

switch: switch.c common.h
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

hub: hub.c common.h
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

# Remove built binaries
clean:
	rm -f $(BINARIES)

# Remove the inter-process communication mailboxes
run-clean:
	rm -f ./tmp/*.bin
