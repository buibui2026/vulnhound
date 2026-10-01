#!/usr/bin/env bash
# DVWA 数据库幂等初始化（M3：登录态检测的前置）。
# 已初始化（凭据可登录）直接退出；否则经 setup.php 建库后再自检。
# 凭据经 VH_LAB_USER/VH_LAB_PASS 覆盖，默认取 lab/README.md 记录的靶场账号。
set -euo pipefail

HOST="${VH_LAB_HOST:-http://localhost:8080}"
DVWA_USER="${VH_LAB_USER:-admin}"
DVWA_PASS="${VH_LAB_PASS:-password}"
JAR=$(mktemp)
trap 'rm -f "$JAR"' EXIT

token_of() {  # $1=页面路径；stdout=页面上的 user_token
  curl -s -c "$JAR" "$HOST/$1" \
    | grep -o "name='user_token' value='[^']*'" | cut -d"'" -f4
}

login_ok() {  # 凭据登录成功（302 → index.php）=0
  local token loc
  token=$(token_of login.php)
  loc=$(curl -s -b "$JAR" -o /dev/null -w '%{redirect_url}' \
    --data-urlencode "username=$DVWA_USER" \
    --data-urlencode "password=$DVWA_PASS" \
    --data-urlencode "Login=Login" \
    --data-urlencode "user_token=$token" \
    "$HOST/login.php")
  [[ "$loc" == *index.php* ]]
}

if login_ok; then
  echo "DVWA 数据库已就绪（凭据自检通过）"
  exit 0
fi

stoken=$(token_of setup.php)
curl -sf -b "$JAR" -o /dev/null \
  --data-urlencode "create_db=Create / Reset Database" \
  --data-urlencode "user_token=$stoken" \
  "$HOST/setup.php"

if login_ok; then
  echo "DVWA 数据库已初始化（setup.php 建库 + 凭据自检通过）"
else
  echo "DVWA 初始化后凭据自检失败——检查 VH_LAB_USER/VH_LAB_PASS" >&2
  exit 1
fi
