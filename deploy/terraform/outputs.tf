output "hosts_file" {
  description = "Input for `nexora testnet --hosts`: name, address, cluster."
  value = join("", [
    for v in local.validators : "${v.name} ${v.public_ip} ${v.cluster}\n"
  ])
}

output "monitor_ip" {
  value = module.monitor.public_ip
}

output "grafana_url" {
  value = "http://${module.monitor.public_ip}:3000"
}

output "validators" {
  value = local.validators
}
