# vehicle-sgo-firmware-extraction-tool

> English documentation: [README_EN.md](README_EN.md)

一个汽车 ECU 固件容器提取与分析工具。

该工具将复杂的汽车固件格式转换输出为 `bin`、`hex` 或 `s19` 格式。

文件类型会优先结合文件头内容识别，再回退到文件后缀。

## 支持格式与处理方式

| 固件/容器类型                                          | 处理方式                                                                                                                                            |
| ------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.sgo`                                                 | 解析 VAG/Bosch SGO 元数据和烧写块；按地址提取 block，自动尝试 BCB Type1 解码。                                                                      |
| `MATT` / `RPRC`                                        | 识别 TI MATT 多核容器；读取 `MSTR` 主表和每个 `RPRC` 子镜像，将段头中的加载地址/大小转换为统一地址段。                                              |
| `.sgm`                                                 | 解析 XML/MIME 结构，读取 `DATENBLOCK` 的地址、大小和 base64 数据，去除 MIME 头并解码；多块时生成合并镜像，单块时只保留分段 binary。                 |
| `.odx` / `.odx-f`                                      | 解析 ODX XML，查找 `<FLASHDATA><DATA>` 中的十六进制字符串，默认跳过小于 `0x100` 字节的小 DATA 项，并将其余内容转换为 binary。                       |
| `.frf` / `.frf-f`                                      | 使用 `data/frf.key` 解密 FRF；校验解密结果为 ZIP；展开 ZIP 成员；如果内部包含 ODX/SGM，则继续执行对应解析流程。                                     |
| `.zip`、`.tar`、`.tgz`、`.tar.gz`、`.7z`、`.rar`       | 递归展开压缩包成员；如果内部包含 `.odx`、`.odx-f` 或 `.sgm`，则继续转换为对应的分段 binary。`.7z` / `.rar` 需要系统安装 `7z`、`7zz` 或 `7za` 命令。 |
| `.mot`、`.s19`、`.srec`                                | 解析 Motorola S-record 文本记录，校验 count/checksum;                                                                                               |
| `.hex`、`.ihex`                                        | 解析 Intel HEX 文本记录，支持 Extended Segment / Linear Address，校验 checksum;                                                                     |
| `.bin`、`.sox`、`.stt`、`.iso`、`.zzz`、`.xsl`、`.txt` | 默认按 raw 处理；                                                                                                                                   |

## 环境要求

- Python `>=3.10`
- [`uv`](https://github.com/astral-sh/uv)

## 初始化

```powershell
uv sync
```

## 使用方法

### 通用固件容器提取

`main.py` 用于处理 SGO、FRF、ZIP、ODX、SGM 和原始固件类文件：

```powershell
uv run .\main.py firmware\VW\example.sgo
uv run .\main.py firmware\VW\example.sgm
uv run .\main.py firmware\AUDI\example.odx -o extracted\audi_odx
uv run .\main.py firmware\AUDI\example.odx --odx-min-data-size 0x10
uv run .\main.py firmware\TI\LRR2_TI_ARM_0x00000000.bin --output-format hex
uv run .\main.py firmware\BENTLEY\a.frf firmware\VW\b.sgm --batch-out extracted\batch
```

查看命令行帮助：

```powershell
uv run .\main.py --help
```





## 输出目录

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



- `summary.txt`：单个文件的提取摘要
- `manifest.csv`：批量提取状态清单
- `source.sgm`、`source.odx` 等：复制出的原始容器文件
- `<prefix>.hex`：统一 Intel HEX 输出，地址信息保存在 HEX 记录中
- `<prefix>.s19`：统一 Motorola S-record 输出，地址信息保存在 S-record 记录中
- `<prefix>_0xBASE.bin`：按段输出的二进制文件，文件名只包含该段基地址
- `combined_0xBASE.bin`：多块固件的合并二进制镜像，空洞使用 `0xFF`；稀疏地址范围过大时会跳过，避免生成超大文件。
- `decrypted.zip`：FRF 解密后的 ZIP 容器



## 外部参考数据

本项目使用 [`VW_Flash_ref`](https://github.com/bri3d/VW_Flash) 项目中的 `data/frf.key`，用于 FRF 容器解密。



## 注意事项与限制

- ODX `<DATA>` 默认跳过小于 `0x100` 字节的小数据项，避免导出大量 `0x1` 这类流程标记；可用 `--odx-min-data-size` 调整阈值。
- ODX payload 如果还包含 ECU 家族相关的加密或压缩，仍需要额外解密/解压。
- SGM 提取会解码 base64 `DATENBLOCK`，并根据声明的起始地址合并分段。
- SGO 提取支持已知 VAG/Bosch 元数据结构和 BCB Type1 解码 key；不支持的 SGO 变体可能只能得到诊断/原始提取结果。
