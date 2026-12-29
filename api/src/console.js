panel('Block intervals', '/hashrate?include=intervals', ({interval_seconds}) => {
  const spans = Object.entries(interval_seconds)
  return spans.length ? metrics(spans.map(([period, seconds]) => [period, seconds + ' s']))
    : text('p', 'Waiting for more block history.')
})
panel('Mining', '/miner/pending_replay', data => metrics([
  ['Block waiters', data.block_waiters], ['Diamond waiters', data.diamond_waiters],
  ['Pending replay', data.pending_replay]
]))
