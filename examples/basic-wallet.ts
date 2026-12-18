/**
 * Minimal quickstart: create a unified Scruple wallet (on-chain XSL + SIP-0002 eCash)
 * backed by a single 24-word BIP-39 mnemonic.
 */

import {
  ScrupleElectrumClient,
  ScrupleWallet,
  JsonFileStorageAdapter,
  EncryptedStorageAdapter,
  formatXsl,
  parseXsl,
} from '@scruple/sdk';

async function main() {
  const provider = new ScrupleElectrumClient({
    url: 'https://electrum.scruple.money',
    transport: 'http',
  });

  // Persist wallet state encrypted at rest (Argon2id + ChaCha20-Poly1305)
  const storage = new EncryptedStorageAdapter(
    new JsonFileStorageAdapter('./.scruple-wallet-data'),
    'my-strong-passphrase',
  );

  const { wallet, mnemonic } = await ScrupleWallet.create({
    network: 'mainnet',
    provider,
    storage,
  });

  console.log('Backup 24-word seed:', mnemonic);
  console.log('Primary L1 address:', await wallet.onchain.getPrimaryAddress());

  // Sync on-chain UTXOs
  await wallet.onchain.sync();
  console.log('On-chain spendable:', formatXsl(wallet.onchain.getBalance().spendable, { symbol: true }));

  // Join a SIP-0002 eCash federation (verifies 3M > 2N quorum, federation_id & ML-DSA-65 keys)
  const fed = await wallet.ecash.joinFederation('https://scruple.grownostr.org');
  console.log('Joined federation:', fed.federation_id);

  // Example: send 0.5 XSL on-chain
  // const tx = await wallet.onchain.send({ address: 'xsl1p...', amount: parseXsl('0.5') });
  // console.log('Sent L1 txid:', tx.txid);

  // Example: bridge 1 XSL from L1 -> eCash in one call
  // const { quote, l1Tx } = await wallet.depositToMint(fed.federation_id, parseXsl('1.0'));
  // await wallet.ecash.watchMintQuote(fed.federation_id, quote.quote_id);

  // Example: send a portable scashA... eCash token
  // const sent = await wallet.ecash.send(fed.federation_id, parseXsl('0.1'), { memo: 'Coffee' });
  // console.log('Token:', sent.token);

  console.log('Parse check:', parseXsl('1.25 XSL').toString(), 'grains');
}

main().catch(console.error);
