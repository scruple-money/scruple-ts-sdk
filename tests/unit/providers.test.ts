import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WebSocketServer, WebSocket as WsClient } from 'ws';
import { ScrupleElectrumClient } from '../../src/providers/electrum.js';
import { ScrupleRpcClient } from '../../src/providers/rpc.js';

describe('Chain Providers: ScrupleElectrumClient (HTTP + WS) & ScrupleRpcClient', () => {
  let electrumServer: http.Server;
  let electrumWss: WebSocketServer;
  let electrumPort = 0;

  let rpcServer: http.Server;
  let rpcPort = 0;
  let rpcUtxoBatchSizes: number[] = [];
  let rpcSeenHeaders: Record<string, string | string[] | undefined> = {};

  beforeAll(async () => {
    // 1. Mock scruple-electrum server (HTTP POST / + GET /health + WS /ws)
    electrumServer = http.createServer((req, res) => {
      if (req.method === 'GET' && req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', height: 555, best_block_hash: 'aa'.repeat(32) }));
        return;
      }
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body);
        const handleOne = (msg: { id: number; method: string; params: unknown[] }) => {
          switch (msg.method) {
            case 'server.features':
              return {
                jsonrpc: '2.0',
                id: msg.id,
                result: {
                  server_version: 'scruple-electrum/0.1.0',
                  protocol_min: '1.0',
                  protocol_max: '1.0',
                  network: 'testnet',
                  genesis_hash: '00'.repeat(32),
                  hash_function: 'blake3',
                  coinbase_maturity: 6,
                  block_reward: 100_000_000,
                  dust_floor: 5000,
                  min_relay_fee_per_byte: 1,
                  max_tx_size: 100_000,
                  max_standard_tx_outputs: 64,
                  max_batch_size: 100,
                  max_subscriptions: 1000,
                },
              };
            case 'blockchain.address.listunspent':
              return {
                jsonrpc: '2.0',
                id: msg.id,
                result:
                  msg.params[0] === '11'.repeat(32)
                    ? [
                        {
                          tx_hash: '22'.repeat(32),
                          height: 100,
                          tx_index: 1,
                          out_index: 0,
                          outpoint: '100:1:0',
                          value: 50_000_000,
                          addr_version: 1,
                          is_coinbase: false,
                          mature: true,
                          spent_in_mempool: false,
                        },
                      ]
                    : [],
              };
            case 'blockchain.address.get_history':
              return {
                jsonrpc: '2.0',
                id: msg.id,
                result:
                  msg.params[0] === '11'.repeat(32)
                    ? {
                        items: [
                          {
                            tx_hash: '22'.repeat(32),
                            height: 100,
                            tx_index: 1,
                            timestamp: 1800000000,
                            fee: 350,
                            net_delta: 50_000_000,
                          },
                        ],
                        total: 1,
                        offset: 0,
                        limit: 100,
                        has_more: false,
                      }
                    : { items: [], total: 0, offset: 0, limit: 100, has_more: false },
              };
            case 'blockchain.estimatefee':
              return { jsonrpc: '2.0', id: msg.id, result: 2.3 };
            case 'blockchain.transaction.broadcast':
              return { jsonrpc: '2.0', id: msg.id, result: 'ab'.repeat(32) };
            case 'blockchain.transaction.bump':
              return { jsonrpc: '2.0', id: msg.id, result: 'cd'.repeat(32) };
            default:
              return { jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'not found' } };
          }
        };

        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (Array.isArray(parsed)) {
          res.end(JSON.stringify(parsed.map(handleOne)));
        } else {
          res.end(JSON.stringify(handleOne(parsed)));
        }
      });
    });

    electrumWss = new WebSocketServer({ server: electrumServer, path: '/ws' });
    electrumWss.on('connection', (ws) => {
      ws.on('message', (data) => {
        const msg = JSON.parse(data.toString()) as { id: number; method: string; params: unknown[] };
        if (msg.method === 'blockchain.address.subscribe') {
          const addr = String(msg.params[0]);
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: 'status_initial' }));
          setTimeout(() => {
            ws.send(
              JSON.stringify({
                jsonrpc: '2.0',
                method: 'blockchain.address.subscribe',
                params: [addr, 'status_updated'],
              }),
            );
          }, 20);
        } else if (msg.method === 'blockchain.address.unsubscribe') {
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: true }));
        } else if (msg.method === 'server.ping') {
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: null }));
        }
      });
    });

    await new Promise<void>((resolve) => {
      electrumServer.listen(0, '127.0.0.1', () => {
        electrumPort = (electrumServer.address() as { port: number }).port;
        resolve();
      });
    });

    // 2. Mock scrupled RPC server
    rpcServer = http.createServer((req, res) => {
      rpcSeenHeaders = { ...req.headers };
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        // Verify auth cookie
        if (req.headers['x-scruple-cookie'] !== 'test-cookie-secret') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
          return;
        }
        const { method, params } = JSON.parse(body) as {
          method: string;
          params: Record<string, unknown>;
        };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (method === 'info') {
          res.end(
            JSON.stringify({
              ok: true,
              result: {
                network: 'devnet',
                height: 12,
                best_block_hash: 'ee'.repeat(32),
                coinbase_maturity: 2,
                dust_floor: 5000,
                min_relay_fee_per_byte: 1,
              },
            }),
          );
        } else if (method === 'utxos') {
          const hashes = (params.addr_hashes as string[]) ?? [];
          rpcUtxoBatchSizes.push(hashes.length);
          // Test byte-array serialization matching Rust `Utxo` serde format!
          const byteArr = Array.from({ length: 32 }, () => 0x11);
          res.end(
            JSON.stringify({
              ok: true,
              result: hashes.includes('11'.repeat(32))
                ? [
                    {
                      outpoint: { height: 5, tx_index: 0, out_index: 0 },
                      utxo: {
                        txid: Array.from({ length: 32 }, () => 0x33),
                        output: { addr_version: 1, addr_hash: byteArr, amount: 100_000_000 },
                        is_coinbase: true,
                      },
                      mature: true,
                    },
                  ]
                : [],
            }),
          );
        } else if (method === 'submit_tx') {
          res.end(JSON.stringify({ ok: true, result: { txid: 'ff'.repeat(32) } }));
        } else {
          res.end(JSON.stringify({ ok: false, error: `unknown method ${method}` }));
        }
      });
    });

    await new Promise<void>((resolve) => {
      rpcServer.listen(0, '127.0.0.1', () => {
        rpcPort = (rpcServer.address() as { port: number }).port;
        resolve();
      });
    });
  });

  afterAll(async () => {
    electrumWss.close();
    electrumServer.close();
    rpcServer.close();
  });

  it('communicates with scruple-electrum over HTTP batching and WebSocket subscriptions', async () => {
    const httpClient = new ScrupleElectrumClient({
      url: `http://127.0.0.1:${electrumPort}`,
      transport: 'http',
    });

    const info = await httpClient.getChainInfo();
    expect(info.network).toBe('testnet');
    expect(info.height).toBe(555);
    expect(info.coinbaseMaturity).toBe(6);

    const utxos = await httpClient.getUtxos(['11'.repeat(32), '99'.repeat(32)]);
    expect(utxos).toHaveLength(1);
    expect(utxos[0]!.amount).toBe(50_000_000n);
    expect(utxos[0]!.outpoint.height).toBe(100n);

    const seen = await httpClient.getSeenAddresses(['11'.repeat(32), '99'.repeat(32)]);
    expect(seen).toEqual(['11'.repeat(32)]);

    const feeRate = await httpClient.estimateFeeRate(1);
    expect(feeRate).toBe(3n); // ceil(2.3)

    expect(await httpClient.broadcastTransaction('00')).toBe('ab'.repeat(32));
    expect(await httpClient.bumpTransaction('00')).toBe('cd'.repeat(32));

    // WebSocket push subscription
    const wsClient = new ScrupleElectrumClient({
      url: `ws://127.0.0.1:${electrumPort}/ws`,
      transport: 'ws',
      WebSocket: WsClient as unknown as NonNullable<
        ConstructorParameters<typeof ScrupleElectrumClient>[0]['WebSocket']
      >,
    });

    const statuses: Array<string | null> = [];
    const unsub = await wsClient.subscribeAddress('11'.repeat(32), (s) => statuses.push(s));
    await new Promise((r) => setTimeout(r, 60));
    expect(statuses).toEqual(['status_initial', 'status_updated']);
    await unsub();
    await wsClient.close();
  });

  it('communicates with scrupled RPC with fixed Content-Length, cookie auth, and 1,000-address batching', async () => {
    rpcUtxoBatchSizes = [];
    const rpc = new ScrupleRpcClient({
      url: `http://127.0.0.1:${rpcPort}`,
      cookieToken: 'test-cookie-secret',
    });

    const info = await rpc.getChainInfo();
    expect(info.network).toBe('devnet');
    expect(info.height).toBe(12);
    expect(rpcSeenHeaders['content-length']).toBeDefined();
    expect(rpcSeenHeaders['x-scruple-cookie']).toBe('test-cookie-secret');
    expect(String(rpcSeenHeaders['authorization'])).toMatch(/^Basic /);

    // Query 1,250 address hashes -> must auto-split into [1000, 250] batches!
    const manyHashes = ['11'.repeat(32)];
    for (let i = 1; i < 1250; i++) {
      manyHashes.push(i.toString(16).padStart(64, '0'));
    }
    const utxos = await rpc.getUtxos(manyHashes);
    expect(rpcUtxoBatchSizes).toEqual([1000, 250]);
    expect(utxos).toHaveLength(1);
    expect(utxos[0]!.amount).toBe(100_000_000n);
    expect(utxos[0]!.txid).toBe('33'.repeat(32));

    expect(await rpc.broadcastTransaction('00')).toBe('ff'.repeat(32));
  });
});
