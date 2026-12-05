# arpZebra 的 Linux 安装 / 卸载 / 测试
# 日常使用不需要安装，在仓库目录里 ./start.sh 即可。安装后会得到 arpzebra 命令和应用菜单项。

PREFIX  ?= /opt/arpzebra
BINDIR  ?= /usr/local/bin
DESKTOP ?= /usr/share/applications/arpzebra.desktop

# 服务运行需要的文件（独立脚本只在 Windows 上用，不装）
MODULES := plat.py plat_win.py plat_linux.py launch.py arzebra_v2.py arzebra_v3.py
PY := $(shell test -x .venv/bin/python && echo .venv/bin/python || echo python3)

.PHONY: install uninstall test e2e

# 需要 root：sudo make install
install:
	install -d $(PREFIX)/arpzebra
	install -m 644 $(addprefix arpzebra/,$(MODULES)) $(PREFIX)/arpzebra/
	install -m 644 index.html requirements.txt README.md $(PREFIX)/
	python3 -m venv $(PREFIX)/.venv
	$(PREFIX)/.venv/bin/python -m pip install -q -r $(PREFIX)/requirements.txt
	sed 's|@PREFIX@|$(PREFIX)|g' packaging/arpzebra.in > $(BINDIR)/arpzebra
	chmod 755 $(BINDIR)/arpzebra
	install -m 644 packaging/arpzebra.desktop $(DESKTOP)
	@echo "[+] 已安装：$(BINDIR)/arpzebra（终端里运行，会要求输入 sudo 密码）"

uninstall:
	rm -rf $(PREFIX) $(BINDIR)/arpzebra $(DESKTOP)

# 单元 + 集成回归，不需要 root，也不真发包
test:
	$(PY) tests/run_all.py

# 端到端测试：用网络命名空间搭三台「机器」跑真实的 ARP / NDP 欺骗。需要 root
e2e:
	bash tests/netns_e2e.sh
