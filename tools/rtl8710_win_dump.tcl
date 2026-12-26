# RTL8710 Windows 兼容 dump 补丁（2026-11-13）
# ------------------------------------------------------------------
# 用途：
#   rtl8710-openocd 项目自带的 script/rtl8710.ocd 里，
#   rtl8710_flash_read 用了 Unix 专有依赖：
#       dump_image /tmp/_rtl8710_flasher.bin ...
#       exec dd conv=notrunc if=/tmp/... of=$local_filename bs=1 seek=$offset
#   原生 Windows 没有 /tmp 和 dd → 直接跑会失败。
#
# 本补丁重新定义 rtl8710_flash_read：每个 256KB 块直接 dump_image
# 到 <目标>.partN，**零外部依赖**，随后用 合并dump分块.py 拼接。
#
# 用法（在 -f script/rtl8710.ocd 之后加载，覆盖同名 proc）：
#   openocd -f interface/stlink-v2.cfg -f script/rtl8710.ocd \
#           -f rtl8710_win_dump.tcl \
#           -c "init" -c "halt" \
#           -c "rtl8710_flash_read_id" \
#           -c "rtl8710_flash_read C:/path/dump_full.bin 0 1048576" \
#           -c "shutdown"
#
# 安全：只调用 rtl8710_flasher_read_block / dump_image，
#       不含任何 write / erase / mass_erase / verify-write 操作。
# ------------------------------------------------------------------

proc rtl8710_flash_read {local_filename loc size} {
    global rtl8710_flasher_buffer_size
    rtl8710_flasher_init
    set idx 0
    for {set offset 0} {$offset < $size} {set offset [expr {$offset + $rtl8710_flasher_buffer_size}]} {
        set len [expr {$size - $offset}]
        if {$len > $rtl8710_flasher_buffer_size} {
            set len $rtl8710_flasher_buffer_size
        }
        set flash_offset [expr {$loc + $offset}]
        echo "read offset $flash_offset ($len bytes) -> ${local_filename}.part${idx}"
        rtl8710_flasher_read_block $flash_offset $len
        dump_image "${local_filename}.part${idx}" [expr {$rtl8710_flasher_buffer + 0x20}] $len
        incr idx
    }
    echo "done: $idx part(s). Next: python 合并dump分块.py $local_filename"
}
