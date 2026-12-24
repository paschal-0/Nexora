output "hosts_file" {
  description = "Input for `nexora testnet --hosts`: name, address, cluster [role]."
  value = join("", concat(
    [for v in local.validators : "${v.name} ${v.public_ip} ${v.cluster}\n"],
    [for s in local.sentries : "${s.name} ${s.public_ip} ${s.cluster} sentry:${s.validator}\n"],
  ))
}

output "sentries" {
  value = local.sentries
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
