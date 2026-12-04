'''AIRDROP_CSV_FILE: required where the genesis pays the airdrop, optional on devnet (no airdrop).'''
import pytest

from electrumx.lib.coins import Evrmore, EvrmoreDevnet, EvrmoreTestnet
from electrumx.server.block_processor import BlockProcessor

read = BlockProcessor.read_airdrop_indexes


def test_devnet_needs_no_file():
    assert EvrmoreDevnet.GENESIS_AIRDROP is False
    assert read(None, EvrmoreDevnet.GENESIS_AIRDROP) == set()


def test_mainnet_and_testnet_need_one():
    for coin in (Evrmore, EvrmoreTestnet):
        assert coin.GENESIS_AIRDROP is True
        with pytest.raises(ValueError):
            read(None, coin.GENESIS_AIRDROP)


def test_files(tmp_path):
    empty = tmp_path / 'empty.csv'
    empty.write_text('')
    assert read(str(empty), True) == set()
    f = tmp_path / 'idx.csv'
    f.write_text('1,5,99999999\n\n')
    assert read(str(f), True) == {1, 5, 99999999}
