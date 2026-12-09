BIN     := paczen
TEST_BIN := test_upgrade
CLI_TEST_BIN := test_upgrade_cli
SRC     := src/main.c \
           src/util.c \
           src/telemetry.c \
           src/cache.c \
           src/packages.c \
           src/systemd_health.c \
           src/hardware.c \
           src/sysinfo.c
OBJ     := $(SRC:.c=.o)
HDR     := src/upgrade.h

PREFIX  ?= /usr/local
DESTDIR ?=

CFLAGS  ?= -O2 -pipe
CFLAGS  += -Wall -Wextra -Isrc
CPPFLAGS += $(shell pkg-config --cflags libalpm libcurl 2>/dev/null)
LDLIBS  += $(shell pkg-config --libs libalpm libcurl 2>/dev/null || echo -lalpm -lcurl)

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

src/%.o: src/%.c $(HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

# Sanitizer build for development: make debug && ./paczen -c
debug: CFLAGS := -O1 -g -fsanitize=address,undefined -Wall -Wextra -Isrc
debug: LDFLAGS += -fsanitize=address,undefined
debug: clean $(BIN)

test: CFLAGS := -O1 -g -fsanitize=address,undefined -Wall -Wextra -Isrc
test: LDFLAGS += -fsanitize=address,undefined
test: tests/test_upgrade.c $(SRC) $(HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $(CLI_TEST_BIN) $(SRC) $(LDLIBS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $(TEST_BIN) tests/test_upgrade.c $(filter-out src/main.c,$(SRC)) $(LDLIBS)
	./$(TEST_BIN) ./$(CLI_TEST_BIN)
	rm -f $(TEST_BIN) $(CLI_TEST_BIN)

install: $(BIN)
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)
	ln -sf $(BIN) $(DESTDIR)$(PREFIX)/bin/up
	install -Dm644 man/paczen.1 $(DESTDIR)$(PREFIX)/share/man/man1/paczen.1
	ln -sf paczen.1 $(DESTDIR)$(PREFIX)/share/man/man1/up.1
	install -Dm644 completions/paczen.bash $(DESTDIR)$(PREFIX)/share/bash-completion/completions/paczen
	ln -sf paczen $(DESTDIR)$(PREFIX)/share/bash-completion/completions/up
	install -Dm644 completions/_paczen $(DESTDIR)$(PREFIX)/share/zsh/site-functions/_paczen
	install -Dm644 completions/paczen.fish $(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d/paczen.fish
	ln -sf paczen.fish $(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d/up.fish

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(BIN) $(DESTDIR)$(PREFIX)/bin/up \
		$(DESTDIR)$(PREFIX)/share/man/man1/paczen.1 \
		$(DESTDIR)$(PREFIX)/share/man/man1/up.1 \
		$(DESTDIR)$(PREFIX)/share/bash-completion/completions/paczen \
		$(DESTDIR)$(PREFIX)/share/bash-completion/completions/up \
		$(DESTDIR)$(PREFIX)/share/zsh/site-functions/_paczen \
		$(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d/paczen.fish \
		$(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d/up.fish

clean:
	rm -f $(BIN) $(OBJ) $(TEST_BIN) $(CLI_TEST_BIN)

publish-aur:
	@VER=$$(sed -n 's/^#define UPGRADE_VERSION "\([^"]*\)"/\1/p' src/upgrade.h); \
	TMPD=$$(mktemp -d); trap 'rm -rf "$$TMPD"' EXIT; \
	curl -fsSL "https://github.com/johnpapa38/paczen/archive/refs/tags/v$${VER}.tar.gz" -o "$$TMPD/paczen-$${VER}.tar.gz"; \
	SUM=$$(sha256sum "$$TMPD/paczen-$${VER}.tar.gz" | awk '{print $$1}'); \
	sed -i "s/^pkgver=.*/pkgver=$${VER}/; s/^sha256sums=.*/sha256sums=('$${SUM}')/" packaging/paczen/PKGBUILD; \
	(cd packaging/paczen && makepkg --printsrcinfo > .SRCINFO && cp PKGBUILD .SRCINFO "$$TMPD/"); \
	(cd "$$TMPD" && makepkg -f --noconfirm); \
	GIT_SSH_COMMAND="ssh -i $${AUR_SSH_KEY:-$$HOME/.ssh/aur} -o IdentitiesOnly=yes" git clone ssh://aur@aur.archlinux.org/paczen.git "$$TMPD/aur"; \
	cp packaging/paczen/PKGBUILD packaging/paczen/.SRCINFO "$$TMPD/aur/"; \
	(cd "$$TMPD/aur" && git add PKGBUILD .SRCINFO && (git diff --cached --quiet || (git commit -m "Release paczen $${VER}" && git push origin master)))

.PHONY: all debug test install uninstall clean publish-aur
