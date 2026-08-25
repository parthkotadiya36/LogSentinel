# LogSentinel Public Benchmark Dataset

## Dataset Provenance & Source

This directory contains a small, representative subset of real-world OpenSSH security authentication logs derived from **LogHub**:

- **Source Repository**: [LogHub OpenSSH Dataset](https://github.com/logpai/loghub)
- **Maintainers**: LogPAI Team (Chinese University of Hong Kong / LogPAI Research)
- **License**: Apache License 2.0

## Purpose & Usage

1. **Validation & Testing**: Serves as a public benchmark dataset to test LogSentinel's parser and correlation rules on real-world OpenSSH telemetry format.
2. **Representative Subset**: Contains a curated sample of 18 authentication events (SSH password failures, invalid user probing, password spraying, successful logins, and sudo executions).
3. **Isolation & Safety**: This dataset is static, offline public test data. It is NOT a live attack feed, nor is it synthetic laboratory data created by LogSentinel.

## Citation & Attribution

If using or referencing LogHub data, please cite the original LogPAI paper:

> Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics." IEEE International Conference on Software Reliability Engineering (ISSRE), 2023.
