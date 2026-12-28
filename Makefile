JAVAC ?= javac
JAVA ?= java
OUT_DIR := out
MAIN_CLASSES := $(OUT_DIR)/main
TEST_CLASSES := $(OUT_DIR)/test
MAIN_SRCS := $(shell find src -name '*.java')
TEST_SRCS := $(shell find test -name '*.java')
PORT ?= 8080

.PHONY: compile compile-test test run serve clean

compile:
	mkdir -p $(MAIN_CLASSES)
	$(JAVAC) --release 17 -Xlint:all -Werror -d $(MAIN_CLASSES) $(MAIN_SRCS)

compile-test: compile
	mkdir -p $(TEST_CLASSES)
	$(JAVAC) --release 17 -Xlint:all -Werror -cp $(MAIN_CLASSES) -d $(TEST_CLASSES) $(TEST_SRCS)

test: compile-test
	$(JAVA) -cp $(MAIN_CLASSES):$(TEST_CLASSES) com.bhavygol.sentinelaudit.SentinelAuditTest

run: compile
	$(JAVA) -cp $(MAIN_CLASSES) com.bhavygol.sentinelaudit.Main

serve: compile
	$(JAVA) -cp $(MAIN_CLASSES) com.bhavygol.sentinelaudit.Main --serve $(PORT)

clean:
	rm -rf $(OUT_DIR)
