# workspace.py
"""工作区管理模块（Workspace Manager）
负责为每一次分析创建独立的输出目录，确保数据隔离。
目录结构: output/<project_name>/<YYYYMMDD_HHMMSS>/
"""

import datetime
from pathlib import Path
from config import BASE_OUTPUT_DIR


def create_workspace(project_name: str) -> Path:
    """创建并返回本次分析的工作空间路径。
    返回值:
        Path: 工作目录的完整路径
    """
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    workspace_path = BASE_OUTPUT_DIR / project_name / timestamp
    workspace_path.mkdir(parents=True, exist_ok=True)
    return workspace_path

# 方便外部直接获取最新工作空间（若已有）
def get_latest_workspace(project_name: str) -> Path:
    """获取最近一次创建的工作空间路径（如果存在）。"""
    project_dir = BASE_OUTPUT_DIR / project_name
    if not project_dir.exists():
        raise FileNotFoundError("Workspace root does not exist. Call create_workspace() first.")
    # 按时间排序的子目录列表
    subdirs = sorted([p for p in project_dir.iterdir() if p.is_dir()], reverse=True)
    if not subdirs:
        raise FileNotFoundError("No existing workspace found.")
    return subdirs[0]
