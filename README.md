# vehicle-sgo-firmware-extraction-tool

> English documentation: [README_EN.md](README_EN.md)

一个基于 Python/uv 的汽车 ECU 固件容器提取与分析工具。

本项目用于离线分析固件文件，工具会将容器中的固件载荷提取为二进制文件，并生成摘要与批量清单，便于后续逆向、比对和归档。

## 功能特性

- 提取 VAG 风格 `.sgo` 固件，拆分为独立烧写块。
- 解码 SGM XML/MIME 容器中的 base64 `DATENBLOCK` 固件分段。
- 将 ODX `<FLASHDATA><DATA>` 中的十六进制字符串转换为 `.bin` 文件。
- 使用内置 FRF key 解密 VAG `.frf` 容器，并展开内部 ZIP 内容。
- 处理 ZIP 容器，并自动继续提取内部 ODX/SGM 文件。
- 复制原始固件类文件，例如 `.bin`、`.sox`、`.stt`、`.frf-f`、`.iso`、`.zzz`、`.xsl`、`.txt`。
- 为单文件和批量提取生成 `summary.txt` 与 `manifest.csv` 报告。

## 支持格式

| 格式 | 处理模块 | 输出内容 |
| --- | --- | --- |
| `.sgo` | `src/sgo_extract.py` | 烧写块 `.bin`、合并镜像、元数据摘要 |
| `.sgm` | `src/sgm_extract.py` | 解码后的分段 `.bin` 和 `combined_0xSTART-0xEND.bin` |
| `.odx` | `src/odx_extract.py` | 从十六进制 `<DATA>` 转换出的 `odx_data_NN_0xSIZE.bin` |
| `.frf` | `src/frf_extract.py` | 解密后的 ZIP，以及继续提取出的内部文件 |
| `.zip` | `src/zip_extract.py` | ZIP 成员文件，并继续处理内部 ODX/SGM |
| 原始文件 | `src/raw_extract.py` | 复制为 `source.<ext>` 并生成摘要 |

## 环境要求

- Python `>=3.10`
- [`uv`](https://github.com/astral-sh/uv)

当前项目不依赖第三方 Python 包。

## 初始化

```powershell
uv sync
```

仓库中包含 `data/frf.key`，该文件用于 `.frf` 容器解密。

## 使用方法

### 通用固件容器提取

`main.py` 用于处理 SGO、FRF、ZIP、ODX、SGM 和原始固件类文件：

```powershell
uv run .\main.py firmware\VW\example.sgo
uv run .\main.py firmware\VW\example.sgm
uv run .\main.py firmware\AUDI\example.odx -o extracted\audi_odx
uv run .\main.py firmware\BENTLEY\a.frf firmware\VW\b.sgm --batch-out extracted\batch
```

查看命令行帮助：

```powershell
uv run .\main.py --help
```

### SGO 文件提取

SGO 也通过统一入口 `main.py` 处理：

```powershell
uv run .\main.py firmware\VW\example.sgo
uv run .\main.py firmware\VW\example.sgo -o extracted\vw_sgo
uv run .\main.py firmware\VW\example.sgo --payload-mode decoded
```

SGO 相关参数包括 `--payload-mode` 和 `--bcb-key`，可通过统一帮助查看：

```powershell
uv run .\main.py --help
```

### FRF 快速检查

用于快速查看 FRF 解密后 ZIP 内部成员：

```powershell
uv run python .\src\inspect_vag_firmware.py firmware\BENTLEY\example.frf
```

## 输出目录结构

单文件提取默认输出到：

```text
extracted/<输入文件名>/
```

批量提取输出结构：

```text
<批量输出目录>/
├── manifest.csv
├── summary.txt
├── <输入文件名_1>/
│   ├── source.<ext>
│   ├── summary.txt
│   └── 提取出的载荷文件
└── <输入文件名_2>/
    ├── source.<ext>
    ├── summary.txt
    └── 提取出的载荷文件
```

常见输出文件名：

- `summary.txt`：单个文件的提取摘要
- `manifest.csv`：批量提取状态清单
- `source.sgm`、`source.odx` 等：复制出的原始容器文件
- `sgm_0xSTART-0xEND_0xSIZE.bin`：SGM 解码分段
- `combined_0xSTART-0xEND.bin`：覆盖 START-END 地址范围的合并二进制镜像，空洞使用 `0xFF`
- `odx_data_NN_0xSIZE.bin`：ODX 十六进制数据转换出的二进制文件
- `decrypted.zip`：FRF 解密后的 ZIP 容器

## 源码结构

- `main.py`：顶层统一命令行入口
- `src/sgm_extract.py`：SGM XML/MIME base64 分段提取
- `src/odx_extract.py`：ODX `<DATA>` 十六进制提取
- `src/frf_extract.py`：FRF 解密和 ZIP 成员提取
- `src/zip_extract.py`：ZIP 提取和内部 ODX/SGM 继续处理
- `src/raw_extract.py`：原始固件类文件复制
- `src/utils.py`：共享工具函数
- `src/sgo_extract.py`：SGO 提取模块，由 `main.py` 调用
- `src/inspect_vag_firmware.py`：固件检查辅助脚本
- `data/frf.key`：FRF 解密 key

## 外部参考数据

本项目目前只需要 [`VW_Flash_ref`](https://github.com/bri3d/VW_Flash) 项目中的 `data/frf.key`，用于 FRF 容器解密。除此之外，`VW_Flash_ref` 的其他源码、数据表和工具不是运行时必需内容。
¶ä»æºç ãæ°æ®è¡¨åå·¥å
·ä¸æ¯è¿è¡æ¶å¿
éå
å®¹ã

## 注意事项与限制

- ODX `<DATA>` 提取只是把十六进制字符串转换为原始字节。如果 payload 还包含 ECU 家族相关的加密或压缩，仍需要额外解密/解压。
- SGM 提取会解码 base64 `DATENBLOCK`，并根据声明的起始地址合并分段。
- SGO 提取支持已知 VAG/Bosch 元数据结构和 BCB Type1 解码 key；不支持的 SGO 变体可能只能得到诊断/原始提取结果。
- 合并镜像主要用于分析，不保证可以直接刷写。

## 开发

语法检查：

```powershell
$files = @('.\main.py') + (Get-ChildItem .\src -Filter *.py | ForEach-Object FullName)
uv run python -m py_compile @files
```

快速测试 SGM/ODX 批量提取：

```powershell
uv run .\main.py firmware\VW\example.sgm firmware\AUDI\example.odx --batch-out extracted\test
```
