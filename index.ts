import { env } from "bun";
import { ibkr } from "./ibkr";

if (!env.OAUTH_TOKEN || !env.TOKEN_SECRET || !env.CONSUMER_KEY) {
  console.error("OAUTH_TOKEN, TOKEN_SECRET and CONSUMER_KEY must be set");
  process.exit(1);
}

const res = await ibkr.get("/portfolio/accounts");

console.log(res.status);
const accounts = (await res.json()) as { accountId: string }[];

const accountId = accounts[0]?.accountId;
if (!accountId) {
  console.error("No account ID found");
  process.exit(1);
}

const ledgerRes = await ibkr.get(`/portfolio/${accountId}/ledger`);

console.log(ledgerRes.status);
const ledgerJson = await ledgerRes.json();

console.log({ balances: ledgerJson });

type Position = {
  acctId: string;
  conid: number;
  contractDesc: string;
  position: number;
  mktPrice: number;
  mktValue: number;
  currency: string;
  avgCost: number;
  avgPrice: number;
  realizedPnl: number;
  unrealizedPnl: number;
  exchs: string[];
  expiry: string;
  putOrCall: string;
  multiplier: number;
  strike: string;
  exerciseStyle: string;
  conExchMap: string[];
  assetClass: string;
  undConid: number;
  model: string;
  time: number;
  chineseName: string;
  allExchanges: string;
  listingExchange: string;
  countryCode: string;
  name: string;
  lastTradingDay: string;
  group: string;
  sector: string;
  sectorGroup: string;
  ticker: string;
  type: string;
  hasOptions: boolean;
  fullName: string;
  isUS: boolean;
  isEventContract: boolean;
  pageSize: number;
};

const positionsRes = await ibkr.get(`/portfolio/${accountId}/positions/0`);

console.log(positionsRes.status);
const positionsJson = (await positionsRes.json()) as Position[];
const parsedPositions = positionsJson
  .filter((p) => p.name !== null)
  .map((p) => ({
    ticker: p.ticker,
    name: p.name,
    position: p.position,
    mktPrice: p.mktPrice,
    mktValue: p.mktValue,
    avgCost: p.avgCost,
    avgPrice: p.avgPrice,
    realizedPnl: p.realizedPnl,
    unrealizedPnl: p.unrealizedPnl,
  }));
console.table(parsedPositions);
