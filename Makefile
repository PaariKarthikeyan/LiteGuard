CC = gcc
CFLAGS = -Wall -Wextra -pthread
LIBS = -lssl -lcrypto
SRC = main.c file_monitor.c scanner.c proc_monitor.c quarantine.c logger.c
OUT = liteguard

all: daemon ui

daemon:
	$(CC) $(CFLAGS) $(SRC) -o $(OUT) $(LIBS)

ui:
	$(CC) ui.c -o liteguard-ui -lncurses

clean:
	rm -f $(OUT) liteguard-ui
