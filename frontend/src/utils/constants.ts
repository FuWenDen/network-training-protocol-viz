/** 协议颜色映射（用于时序图、标记等） */
export const PROTOCOL_COLORS: Record<string, string> = {
  TCP: '#1677ff',
  UDP: '#722ed1',
  HTTP: '#52c41a',
  HTTPS: '#52c41a',
  DNS: '#fa8c16',
  DHCP: '#13c2c2',
  ARP: '#eb2f96',
  ICMP: '#f5222d',
  'EtherType': '#8c8c8c',
}

/** 获取协议对应的颜色 */
export function getProtocolColor(protocol: string): string {
  // 先精确匹配
  if (PROTOCOL_COLORS[protocol]) {
    return PROTOCOL_COLORS[protocol]
  }
  // 模糊匹配
  for (const [key, color] of Object.entries(PROTOCOL_COLORS)) {
    if (protocol.includes(key)) return color
  }
  return '#8c8c8c'
}

/** 异常类型颜色 */
export const ANOMALY_COLOR = '#ff4d4f'

/** 协议列表 */
export const SUPPORTED_PROTOCOLS = ['TCP', 'UDP', 'HTTP', 'DNS', 'DHCP', 'ARP', 'ICMP']
