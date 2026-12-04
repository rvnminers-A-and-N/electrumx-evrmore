'''Every network of Evrmore: the coin class equals core's chain parameters (CMainParams,
CTestNetParams, CRegTestParams, CDevNetParams of integration/all with the devnet deployment commits).'''

import pytest

from electrumx.lib import coins

NAME = 'Evrmore'
# (net, class, genesis, P2PKH, P2SH, P2AH, WIF, xpub, xprv, RPC port, burn-mint address, global burn address)
NETWORKS = [
    ('mainnet', 'Evrmore', '0000007b11d0481b2420a7c656ef76775d54ab5b29ee7ea250bc768535693b05', 33, 92, 23, 128, '0488b21e', '0488ade4', 8819, 'EXBurnMintXXXXXXXXXXXXXXXXXXXbdK5E', 'EXBurnXXXXXXXXXXXXXXXXXXXXXXZ8ZjfN'),
    ('testnet', 'EvrmoreTestnet', '00000044bc03f8460e64bc07b080f4929b1cb96fda46b8bd806e57bfb9db82f4', 111, 196, 43, 239, '043587cf', '04358394', 18819, 'n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY', 'n1BurnXXXXXXXXXXXXXXXXXXXXXXU1qejP'),
    ('regtest', 'EvrmoreRegtest', '5177b521d358ee45b83abbe2597a01511846c1bb3c08c14dc762a4649a7d2fc9', 111, 196, 43, 239, '043587cf', '04358394', 18443, 'n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY', 'n1BurnXXXXXXXXXXXXXXXXXXXXXXU1qejP'),
    ('devnet', 'EvrmoreDevnet', '0000215c7586b38ea18a559a3e7e7f237c02a982e30d29abbf340e78efb3ee0f', 132, 135, 100, 232, '030e8245', '030e7e0a', 28819, 'vEBurnMintXXXXXXXXXXXXXXXXXXXSiN4H', 'vEBurnXXXXXXXXXXXXXXXXXXXXXXW3pEUF'),
]
# (net, a genesis hash the class once had by mistake: a DB that stored it still opens)
LEGACY = [('mainnet', '00' * 32), ('testnet', '0000007b11d0481b2420a7c656ef76775d54ab5b29ee7ea250bc768535693b05')]


@pytest.mark.parametrize('row', NETWORKS, ids=[r[0] for r in NETWORKS])
def test_network_constants(row):
    net, cname, genesis, p2pkh, p2sh, p2ah, wif, xpub, xprv, rpc, burn_mint, global_burn = row
    cls = coins.Coin.lookup_coin_class(NAME, net)
    assert cls.__name__ == cname
    assert cls.GENESIS_HASH == genesis
    assert (cls.P2PKH_VERBYTE[0], cls.P2SH_VERBYTES[0][0], cls.P2AH_VERBYTE[0], cls.WIF_BYTE[0]) == (p2pkh, p2sh, p2ah, wif)
    assert (cls.XPUB_VERBYTES.hex(), cls.XPRV_VERBYTES.hex(), cls.RPC_PORT) == (xpub, xprv, rpc)
    assert cls.BURN_MINT_ADDRESS == burn_mint and cls.BURN_ADDRESSES[-1] == burn_mint
    assert cls.BURN_ADDRESSES[-2] == global_burn and len(cls.BURN_ADDRESSES) == 12
    for a in cls.BURN_ADDRESSES:
        cls.pay_to_address_script(a)              # this network's version byte and checksum
    cls.burn_mint_script()
    assert cls.holder_to_address(3, bytes(20))   # token-controlled addresses encode


def test_networks_distinct():
    assert len({r[2] for r in NETWORKS}) == 4
    assert len({r[3] for r in NETWORKS}) >= 3


@pytest.mark.parametrize('net,old', LEGACY)
def test_legacy_genesis(net, old):
    cls = coins.Coin.lookup_coin_class(NAME, net)
    assert old in cls.LEGACY_GENESIS_HASHES and old != cls.GENESIS_HASH
