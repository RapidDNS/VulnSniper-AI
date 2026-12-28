# SourceMapX

批量读取 URL 列表，探测并还原 webpack sourcemap，同时保存页面里的 HTML/JS。

程序来自 [unwebpack-sourcemap](https://github.com/rarecoil/unwebpack-sourcemap)（MIT，见 `LICENSE`），并加了批量远程探测。这里只收录脚本本身，不包含任何扫描结果。

`batch_scanner.py` 默认调用本目录的 `SourceMapX.py`：

```bash
python tools/sourcemapx/SourceMapX.py -m R -d -o sourcemap_output targets/example.com_http.txt
```

依赖在仓库根目录的 `requirements.txt`（`requests`、`beautifulsoup4`、`gevent`）。
