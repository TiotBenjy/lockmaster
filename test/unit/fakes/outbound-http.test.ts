import { describeOutboundHttpContract } from '#test/contracts/outbound-http.contract.js';
import { FAKE_HOSTNAMES, FakeOutboundHttp } from '#test/fakes/outbound-http.js';

describeOutboundHttpContract('faux', async (script) => ({
  http: new FakeOutboundHttp(script),
  urlOf: (host, path) => `https://${FAKE_HOSTNAMES[host]}${path}`,
  hostnameOf: (host) => FAKE_HOSTNAMES[host],
  close: async () => undefined,
}));
