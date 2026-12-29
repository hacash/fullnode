fn main() -> anyhow::Result<()> {
    worker::run(worker::Miner::Diamond)
}
