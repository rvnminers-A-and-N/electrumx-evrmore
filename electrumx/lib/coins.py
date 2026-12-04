# Copyright (c) 2016-2017, Neil Booth
# Copyright (c) 2017, the ElectrumX authors
#
# All rights reserved.
#
# The MIT License (MIT)
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
# LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
# OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
# WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

'''Module providing coin abstraction.

Anything coin-specific should go in this file and be subclassed where
necessary for appropriate handling.
'''

import re
from collections import namedtuple
from decimal import Decimal
from hashlib import sha256

from electrumx.lib import util
from electrumx.lib.hash import Base58, double_sha256, hash_to_hex_str
from electrumx.lib.hash import HASHX_LEN
from electrumx.lib.script import ScriptPubKey
import electrumx.lib.tx as lib_tx
from electrumx.server import daemon
from electrumx.server.session import ElectrumX

Block = namedtuple("Block", "raw header transactions")

try:
    import evrhash
except ImportError:
    import sys
    print('evrhash must be installed from https://github.com/EvrmoreOrg/cpp-evrprogpow', file=sys.stderr)
    sys.exit(1)

class CoinError(Exception):
    '''Exception raised for coin-related errors.'''


class Coin:
    '''Base class of coin hierarchy.'''

    SHORTNAME = "BSV"
    NET = "mainnet"
    REORG_LIMIT = 200
    # Not sure if these are coin-specific
    RPC_URL_REGEX = re.compile('.+@(\\[[0-9a-fA-F:]+\\]|[^:]+)(:[0-9]+)?')
    VALUE_PER_COIN = 100000000
    SESSIONCLS = ElectrumX
    BASIC_HEADER_SIZE = 80
    DEFAULT_MAX_SEND = 1000000
    DESERIALIZER = lib_tx.Deserializer
    MEMPOOL_HISTOGRAM_REFRESH_SECS = 500
    P2PKH_VERBYTE = bytes.fromhex("00")
    P2SH_VERBYTES = [bytes.fromhex("05")]
    # Token-controlled addresses (P2AH, assets_v2 section 7); None where the coin has none.
    P2AH_VERBYTE = None
    # The asset marker after OP_RVN_ASSET / OP_EVR_ASSET, and the K script of the chain's
    # burn-mint address (assets_v2 section 10); None where the coin has none.
    ASSET_MARKER = b'rvn'
    BURN_MINT_ADDRESS = None
    BURN_ADDRESSES = ()
    RPC_PORT = 8332
    GENESIS_HASH = ('000000000019d6689c085ae165831e93'
                    '4ff763ae46a2a6c172b3f1b60a8ce26f')
    GENESIS_ACTIVATION = 100_000_000
    # Peer discovery
    PEER_DEFAULT_PORTS = {'t': '50001', 's': '50002'}
    # Genesis hashes a class once had by mistake: a DB that stored one still opens (db.py).
    LEGACY_GENESIS_HASHES = ()
    WIF_BYTE = bytes.fromhex('80')
    PEERS = []

    ESTIMATEFEE_MODES = (None, 'CONSERVATIVE', 'ECONOMICAL')

    def __new__(cls):
        assert cls.KAWPOW_ACTIVATION_TIME > 0

    @classmethod
    def bucket_estimatefee_block_target(cls, n: int) -> int:
        # values based on https://github.com/bitcoin/bitcoin/blob/af05bd9e1e362c3148e3b434b7fac96a9a5155a1/src/policy/fees.h#L131  # noqa
        if n <= 1:
            return 1
        if n <= 12:
            return n
        if n == 25:  # so common that we make an exception for it
            return n
        if n <= 48:
            return n // 2 * 2
        if n <= 1008:
            return n // 24 * 24
        return 1008

    @classmethod
    def prefetch_limit(cls, height):
        return 100

    @classmethod
    def static_header_offset(cls, height):
        '''Given a header height return its offset in the headers file.

        If header sizes change at some point, this is the only code
        that needs updating.'''
        return height * cls.BASIC_HEADER_SIZE

    @classmethod
    def static_header_len(cls, height):
        '''Given a header height return its length.'''
        return (cls.static_header_offset(height + 1)
                - cls.static_header_offset(height))

    @classmethod
    def lookup_coin_class(cls, name, net):
        '''Return a coin class given name and network.

        Raise an exception if unrecognised.'''
        req_attrs = ['CHAIN_SIZE', 'CHAIN_SIZE_HEIGHT', 'AVG_BLOCK_SIZE']
        for coin in util.subclasses(Coin):
            if (coin.NAME.lower() == name.lower() and
                    coin.NET.lower() == net.lower()):
                coin_req_attrs = req_attrs.copy()
                missing = [attr for attr in coin_req_attrs
                           if not hasattr(coin, attr)]
                if missing:
                    raise CoinError('coin {} missing {} attributes'
                                    .format(name, missing))
                return coin
        raise CoinError('unknown coin {} and network {} combination'
                        .format(name, net))

    @classmethod
    def sanitize_url(cls, url):
        # Remove surrounding ws and trailing /s
        url = url.strip().rstrip('/')
        match = cls.RPC_URL_REGEX.match(url)
        if not match:
            raise CoinError('invalid daemon URL: "{}"'.format(url))
        if match.groups()[1] is None:
            url += ':{:d}'.format(cls.RPC_PORT)
        if not url.startswith('http://') and not url.startswith('https://'):
            url = 'http://' + url
        return url + '/'

    @classmethod
    def hashX_from_script(cls, script):
        '''Returns a hashX from a script.'''
        return sha256(script).digest()[:HASHX_LEN]

    @classmethod
    def address_to_hashX(cls, address):
        '''Return a hashX given a coin address.'''
        return cls.hashX_from_script(cls.pay_to_address_script(address))

    @classmethod
    def hash160_to_P2PKH_script(cls, hash160):
        return ScriptPubKey.P2PKH_script(hash160)

    @classmethod
    def hash160_to_P2PKH_hashX(cls, hash160):
        return cls.hashX_from_script(cls.hash160_to_P2PKH_script(hash160))

    @classmethod
    def pay_to_address_script(cls, address):
        '''Return a pubkey script that pays to a pubkey hash.

        Pass the address (either P2PKH or P2SH) in base58 form.
        '''
        raw = Base58.decode_check(address)

        # Require version byte(s) plus hash160.
        verbyte = -1
        verlen = len(raw) - 20
        if verlen > 0:
            verbyte, hash160 = raw[:verlen], raw[verlen:]

        if verbyte == cls.P2PKH_VERBYTE:
            return cls.hash160_to_P2PKH_script(hash160)
        if verbyte in cls.P2SH_VERBYTES:
            return ScriptPubKey.P2SH_script(hash160)
        if cls.P2AH_VERBYTE is not None and verbyte == cls.P2AH_VERBYTE:
            return ScriptPubKey.P2AH_script(hash160)

        raise CoinError('invalid address: {}'.format(address))

    @classmethod
    def address_to_holder(cls, address):
        '''(holder type 1/2/3, hash160) of a K, S or A address (assets_v2 section 3).'''
        script = cls.pay_to_address_script(address)
        from electrumx.lib.assets_v2 import holder_of_script
        return holder_of_script(script)

    @classmethod
    def holder_to_address(cls, holder_type, hash160):
        '''Base58 address of a holder, or None for a type this coin has no address for.'''
        verbyte = {1: cls.P2PKH_VERBYTE, 2: cls.P2SH_VERBYTES[0], 3: cls.P2AH_VERBYTE}.get(holder_type)
        if verbyte is None:
            return None
        return Base58.encode_check(verbyte + hash160)

    @classmethod
    def burn_mint_script(cls):
        if not cls.BURN_MINT_ADDRESS:
            return None
        return cls.pay_to_address_script(cls.BURN_MINT_ADDRESS)

    @classmethod
    def header_hash(cls, header):
        '''Given a header return hash'''
        return double_sha256(header)

    @classmethod
    def header_prevhash(cls, header):
        '''Given a header return previous hash'''
        return header[4:36]

    @classmethod
    def block_header(cls, block, height):
        '''Returns the block header given a block and its height.'''
        return block[:cls.BASIC_HEADER_SIZE]

    @classmethod
    def block(cls, raw_block, height):
        '''Return a Block namedtuple given a raw block and its height.'''
        header = cls.block_header(raw_block, height)
        txs = cls.DESERIALIZER(raw_block, start=len(header)).read_tx_block()
        return Block(raw_block, header, txs)

    @classmethod
    def decimal_value(cls, value):
        '''Return the number of standard coin units as a Decimal given a
        quantity of smallest units.

        For example 1 BSV is returned for 100 million satoshis.
        '''
        return Decimal(value) / cls.VALUE_PER_COIN


class Evrmore(Coin):
    NAME = "Evrmore"
    # The genesis block pays the airdrop: AIRDROP_CSV_FILE lists its unclaimed output indexes
    GENESIS_AIRDROP = True
    SHORTNAME = "EVR"
    NET = "mainnet"
    XPUB_VERBYTES = bytes.fromhex("0488B21E")
    XPRV_VERBYTES = bytes.fromhex("0488ADE4")
    # Version bytes are decimal in the chain parameters: 33 'E', 92 'e', and 23 'A' for
    # token-controlled addresses (assets_v2 section 14).
    P2PKH_VERBYTE = bytes([33])
    P2SH_VERBYTES = [bytes([92])]
    P2AH_VERBYTE = bytes([23])
    ASSET_MARKER = b'evr'
    BURN_MINT_ADDRESS = 'EXBurnMintXXXXXXXXXXXXXXXXXXXbdK5E'
    # Burn addresses (the vault spec's eligible supply leaves their snapshot weights out, VV-6).
    BURN_ADDRESSES = (
        'EXissueAssetXXXXXXXXXXXXXXXXYiYRBD',
        'EXReissueAssetXXXXXXXXXXXXXXY1ANQH',
        'EXissueSubAssetXXXXXXXXXXXXXWW1ASo',
        'EXissueUniqueAssetXXXXXXXXXXTZjZJ5',
        'EXissueMsgChanneLAssetXXXXXXXD3mRa',
        'EXissueQuaLifierXXXXXXXXXXXXW5Zxyf',
        'EXissueSubQuaLifierXXXXXXXXXUgTjtu',
        'EXissueRestrictedXXXXXXXXXXXZZMynb',
        'EXaddTagBurnXXXXXXXXXXXXXXXXb5HLXh',
        'EXissueMineabLeAssetXXXXXXXXYFtQxy',
        'EXBurnXXXXXXXXXXXXXXXXXXXXXXZ8ZjfN',
        'EXBurnMintXXXXXXXXXXXXXXXXXXXbdK5E',
    )
    GENESIS_HASH = ('0000007b11d0481b2420a7c656ef76775d54ab5b29ee7ea250bc768535693b05')
    LEGACY_GENESIS_HASHES = ('00' * 32,)
    DEFAULT_MAX_SEND = 10_000_000
    
    BASIC_HEADER_SIZE = 120

    CHAIN_SIZE = 0
    CHAIN_SIZE_HEIGHT = 0
    AVG_BLOCK_SIZE = 294
    
    RPC_PORT = 8819
    REORG_LIMIT = 60
    PEERS = [
        'electrum1-mainnet.evrmorecoin.org s t',
        'electrum2-mainnet.evrmorecoin.org s t',
    ]

    @classmethod
    def header_hash(cls, header):
        '''Given a header return the hash.'''

        def reverse_bytes(data):
            b = bytearray(data)
            b.reverse()
            return bytes(b)

        nNonce64 = util.unpack_le_uint64_from(header, 80)[0]  # uint64_t
        mix_hash = reverse_bytes(header[88:120])  # uint256

        header_hash = reverse_bytes(double_sha256(header[:80]))

        final_hash = reverse_bytes(evrhash.light_verify(header_hash, mix_hash, nNonce64))
        return final_hash


class EvrmoreTestnet(Evrmore):
    NET = "testnet"
    XPUB_VERBYTES = bytes.fromhex("043587CF")
    XPRV_VERBYTES = bytes.fromhex("04358394")
    P2PKH_VERBYTE = bytes.fromhex("6F")
    P2SH_VERBYTES = [bytes.fromhex("C4")]
    P2AH_VERBYTE = bytes([43])
    BURN_MINT_ADDRESS = 'n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY'
    # Burn addresses (the vault spec's eligible supply leaves their snapshot weights out, VV-6).
    BURN_ADDRESSES = (
        'n1issueAssetXXXXXXXXXXXXXXXXWdnemQ',
        'n1ReissueAssetXXXXXXXXXXXXXXWG9NLd',
        'n1issueSubAssetXXXXXXXXXXXXXbNiH6v',
        'n1issueUniqueAssetXXXXXXXXXXS4695i',
        'n1issueMsgChanneLAssetXXXXXXT2PBdD',
        'n1issueQuaLifierXXXXXXXXXXXXUysLTj',
        'n1issueSubQuaLifierXXXXXXXXXYffPLh',
        'n1issueRestrictedXXXXXXXXXXXXZVT9V',
        'n1addTagBurnXXXXXXXXXXXXXXXXX5oLMH',
        'n1issueMineabLeAssetXXXXXXXXYecPzM',
        'n1BurnXXXXXXXXXXXXXXXXXXXXXXU1qejP',
        'n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY',
    )
    WIF_BYTE = bytes.fromhex("EF")
    GENESIS_HASH = ('00000044bc03f8460e64bc07b080f4929b1cb96fda46b8bd806e57bfb9db82f4')
    LEGACY_GENESIS_HASHES = ('0000007b11d0481b2420a7c656ef76775d54ab5b29ee7ea250bc768535693b05',)
    
    CHAIN_SIZE = 0
    CHAIN_SIZE_HEIGHT = 0
    AVG_BLOCK_SIZE = 294
    BASIC_HEADER_SIZE = 80

    RPC_PORT = 18819
    REORG_LIMIT = 60
    PEERS = [
        'electrum1-testnet.evrmorecoin.org s t',
        'electrum2-testnet.evrmorecoin.org s t',
    ]

    @classmethod
    def header_hash(cls, header):
        return double_sha256(header)


class EvrmoreRegtest(EvrmoreTestnet):
    '''Local regression-test chain (SHA256d, 80-byte headers; loopback only, never peers).'''
    NET = "regtest"
    GENESIS_HASH = ('5177b521d358ee45b83abbe2597a01511846c1bb3c08c14dc762a4649a7d2fc9')
    LEGACY_GENESIS_HASHES = ()
    RPC_PORT = 18443
    PEERS = []
    REORG_LIMIT = 1000



class EvrmoreDevnet(EvrmoreTestnet):
    '''Development chain (-devnet): SHA256d, 80-byte headers, every deployment always active,
    no airdrop. Values from CDevNetParams (integration/all devnet: genesis
    of feat/devnet, P2AH prefix and the newer burn addresses).'''
    NET = "devnet"
    GENESIS_AIRDROP = False
    XPUB_VERBYTES = bytes.fromhex("030E8245")      # "edub"
    XPRV_VERBYTES = bytes.fromhex("030E7E0A")      # "edrv"
    P2PKH_VERBYTE = bytes([132])                   # 'v'
    P2SH_VERBYTES = [bytes([135])]                 # 'w'
    WIF_BYTE = bytes([232])
    P2AH_VERBYTE = bytes([100])                    # 'h'
    BURN_MINT_ADDRESS = 'vEBurnMintXXXXXXXXXXXXXXXXXXXSiN4H'
    BURN_ADDRESSES = (
        'vEissueAssetXXXXXXXXXXXXXXXXZt1TKa',
        'vEReissueAssetXXXXXXXXXXXXXXWCBKyR',
        'vEissueSubAssetXXXXXXXXXXXXXXyq78q',
        'vEissueUniqueAssetXXXXXXXXXXVUTkea',
        'vEissueMsgChanneLAssetXXXXXXUAwhs2',
        'vEissueQuaLifierXXXXXXXXXXXXUE9Wur',
        'vEissueSubQuaLifierXXXXXXXXXXMQETW',
        'vEissueRestrictedXXXXXXXXXXXcg3XfK',
        'vEaddTagBurnXXXXXXXXXXXXXXXXbCtYkC',
        'vEissueMineabLeAssetXXXXXXXXZJMn8g',
        'vEBurnXXXXXXXXXXXXXXXXXXXXXXW3pEUF',
        'vEBurnMintXXXXXXXXXXXXXXXXXXXSiN4H',
    )
    GENESIS_HASH = ('0000215c7586b38ea18a559a3e7e7f237c02a982e30d29abbf340e78efb3ee0f')
    LEGACY_GENESIS_HASHES = ()
    CHAIN_SIZE = 0
    CHAIN_SIZE_HEIGHT = 0
    AVG_BLOCK_SIZE = 294
    RPC_PORT = 28819
    PEER_DEFAULT_PORTS = {'t': '50031', 's': '50032'}
    PEERS = []
    REORG_LIMIT = 1000
