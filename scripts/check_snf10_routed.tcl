# Run with Vivado 2022.2 -mode batch from a fresh, short working directory.
# The script copies this project before launching runs and never writes back to it.
set root [file normalize [file join [file dirname [info script]] ..]]
set original [file join $root hdl projects antsdre310 antsdre310.xpr]
set library [file join $root hdl library]
set dest [file normalize [file join [pwd] route_check]]
set resume [expr {$argv eq "resume-impl"}]
if {$resume} {
    open_project [file join $dest route_check.xpr]
} else {
    if {[file exists $dest]} { error "Use a new working directory: $dest already exists" }
    open_project -read_only $original
    save_project_as route_check $dest
}
if {[file normalize [get_property DIRECTORY [current_project]]] ne $dest} {
    error "Refusing to modify original runs"
}
set_property ip_repo_paths [list $library] [current_project]
update_ip_catalog
foreach name {bt_sniffer_48ch_engine pfb_sniffer_ctrl_axilite pl_bt_hop_controller pl_ble_hop_controller tdm_bredr_sync_framer tdm_ble_sync_framer} {
    set copy [get_files -quiet */${name}.v]
    if {[llength $copy] != 1 || [get_property IS_ENABLED $copy] != 1} {
        error "Missing or ambiguous source: $name"
    }
    puts "SNF10 source: $copy"
}
foreach run [get_runs] {
    set dir [file normalize [get_property DIRECTORY $run]]
    if {![string match -nocase "$dest/*" $dir]} { error "Run outside sandbox: $dir" }
}
# Vivado 2022.2 skips ADI external IP sources during save_project_as
# (IP_Flow 19-7005). Copy them from hdl/library into the sandbox only.
foreach rel {ip/xilinx/common/up_xfer_cntrl_constr.xdc ip/xilinx/common/ad_rst_constr.xdc
             ip/xilinx/common/up_xfer_status_constr.xdc ip/xilinx/common/up_clock_mon_constr.xdc
             common/ad_perfect_shuffle.v} {
    set librel [regsub {^ip/} $rel {}]
    set src [file join $library $librel]
    set dst [file join $dest route_check.gen sources_1 bd system $rel]
    if {![file exists $src]} { error "Missing ADI source: $src" }
    file mkdir [file dirname $dst]
    if {![file exists $dst]} { file copy $src $dst }
}
reset_run impl_1
if {!$resume} {
    reset_run synth_1
    reset_run system_bt_sniffer_48_0_0_synth_1
}
launch_runs impl_1 -to_step route_design -jobs 4
wait_on_run impl_1
if {![string match "*route_design Complete*" [get_property STATUS [get_runs impl_1]]]} {
    error "Implementation incomplete: [get_property STATUS [get_runs impl_1]]"
}
open_run impl_1
report_route_status -file snf10_route_status.rpt
report_timing_summary -report_unconstrained -file snf10_timing_summary_routed.rpt
foreach delay {max min} {
    set paths [get_timing_paths -delay_type $delay -max_paths 1]
    if {![llength $paths]} { error "No timed $delay paths" }
    set slack [get_property SLACK $paths]
    puts "SNF10 routed $delay slack: $slack ns"
    if {$slack < 0} { error "Timing violation: $delay slack $slack ns" }
}
