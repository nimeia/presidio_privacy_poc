# Presidio 隐私识别 POC（含测试）

本项目是一个可运行的 Presidio POC，覆盖：
- 手机号（中国手机号）
- 邮箱
- 身份证（中国 18 位，含校验位校验）
- 银行卡（CREDIT_CARD，Presidio 内置）
- JWT（校验 header/payload 可 base64url 解码并解析为 JSON）
- 连接串（JDBC/URI/常见配置项）

> 说明：连接串检测属于启发式规则，误报/漏报需结合你们真实配置样式继续收敛。

## 设计要点（重要）

为保证 **CPU/离线环境也能跑**，本项目使用了一个 **spaCy blank 模型** 的轻量 NLP 引擎（不依赖下载 `en_core_web_sm`）。
我们要识别的隐私类型（手机号/邮箱/卡号/JWT/连接串/身份证）主要由 **正则/校验器** 完成，因此不需要高质量 NER。

## 安装 & 运行

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

pip install -r requirements.txt

# 方式 A（推荐）：升级 pip 以支持 pyproject 的 editable 安装
python -m pip install --upgrade pip setuptools wheel
pip install -e .

# 方式 B：不升级 pip（或不需要 editable），直接安装
# pip install .

# 方式 C：不安装，直接运行（适合只跑 POC/测试）
# PYTHONPATH=src python -m privacy_poc.cli

# 运行示例
python -m privacy_poc.cli

# 运行测试
pytest -q
```

## 目录结构

- src/privacy_poc/engine.py   引擎：构建 Analyzer、识别器实现
- src/privacy_poc/cli.py      示例 CLI
- tests/                      pytest 测试用例


## 使用方式

```bash
# 扫描文件
python -m privacy_poc.cli --file ./sample.txt

# 直接扫描文本
python -m privacy_poc.cli --text "手机号:13800138000"

# 只检测不输出脱敏文本
python -m privacy_poc.cli --file ./sample.txt --no-anonymize
```
