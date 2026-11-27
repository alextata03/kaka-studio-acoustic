#!/bin/bash
set -e
cd "$(dirname "$0")"
cp "KAKA STUDIO PRO · 专业音箱仿真工作站.html" "public/app.html"
echo "✓ 已同步最新 KAKA STUDIO PRO · 专业音箱仿真工作站.html -> public/app.html"
npx --yes wrangler pages deploy public --project-name=kaka-studio-acoustic --branch=main
