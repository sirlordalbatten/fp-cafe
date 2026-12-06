import { test } from "node:test";
import assert from "node:assert/strict";
import { parseQuery, pickServer, rdapLookup, summarise } from "../rdap.mjs";

test("queries are validated and reduced to what a registry can answer", () => {
  assert.deepEqual(parseQuery("hxxps://login.evil-example[.]com/path?x=1"), { type: "domain", value: "evil-example.com" });
  assert.deepEqual(parseQuery("shop.example.co.uk"), { type: "domain", value: "example.co.uk" });
  assert.deepEqual(parseQuery("8.8.8.8"), { type: "ip", value: "8.8.8.8" });
  assert.deepEqual(parseQuery("2606:4700:4700::1111"), { type: "ip", value: "2606:4700:4700::1111" });
  assert.deepEqual(parseQuery("AS13335"), { type: "asn", value: "13335" });
  assert.deepEqual(parseQuery("bücher.de"), { type: "domain", value: "xn--bcher-kva.de" });
  for (const bad of ["", "localhost", "999.1.1.1", "http://", "a b c", "../../etc/passwd", "x".repeat(400), "javascript:alert(1)"]) assert.equal(parseQuery(bad), null, bad);
});

const BOOT = {
  "dns.json": { services: [[["com", "net"], ["https://rdap.verisign.com/com/v1/"]], [["dev"], ["http://insecure.example/", "https://pubapi.registry.google/rdap/"]]] },
  "ipv4.json": { services: [[["8.0.0.0/8"], ["https://rdap.arin.net/registry/"]], [["1.0.0.0/8"], ["https://rdap.apnic.net/"]]] },
  "ipv6.json": { services: [[["2600::/12"], ["https://rdap.arin.net/registry/"]]] },
  "asn.json": { services: [[["13312-18431"], ["https://rdap.arin.net/registry/"]]] },
};
test("the registry comes from IANA's bootstrap files, HTTPS only", () => {
  assert.equal(pickServer({ type: "domain", value: "example.com" }, BOOT["dns.json"]), "https://rdap.verisign.com/com/v1/");
  assert.equal(pickServer({ type: "domain", value: "albux.dev" }, BOOT["dns.json"]), "https://pubapi.registry.google/rdap/");
  assert.equal(pickServer({ type: "ip", value: "8.8.8.8" }, BOOT["ipv4.json"]), "https://rdap.arin.net/registry/");
  assert.equal(pickServer({ type: "ip", value: "2606:4700::1" }, BOOT["ipv6.json"]), "https://rdap.arin.net/registry/");
  assert.equal(pickServer({ type: "asn", value: "13335" }, BOOT["asn.json"]), "https://rdap.arin.net/registry/");
  assert.equal(pickServer({ type: "domain", value: "example.zz" }, BOOT["dns.json"]), null);
});

test("a domain lookup returns a short summary without personal contacts", async () => {
  const created = new Date(Date.now() - 3 * 864e5).toISOString();
  const fx = async (url) => {
    const name = url.split("/").pop();
    if (BOOT[name]) return new Response(JSON.stringify(BOOT[name]));
    if (url.includes("verisign")) return new Response(JSON.stringify({ ldhName: "EVIL-EXAMPLE.COM", status: ["client transfer prohibited"], events: [{ eventAction: "registration", eventDate: created }, { eventAction: "expiration", eventDate: "2027-12-01T00:00:00Z" }],
      nameservers: [{ ldhName: "NS1.EXAMPLE-DNS.COM" }], secureDNS: { delegationSigned: false },
      entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Example Registrar, Inc."]]], publicIds: [{ type: "IANA Registrar ID", identifier: "9999" }] },
        { roles: ["registrant"], vcardArray: ["vcard", [["fn", {}, "text", "Private Person"], ["email", {}, "text", "person@example.org"]]] }],
      links: [{ rel: "related", type: "application/rdap+json", href: "https://rdap.registrar.example/domain/evil-example.com" }] }), { headers: { "Content-Type": "application/rdap+json" } });
    if (url.includes("registrar.example")) return new Response(JSON.stringify({ entities: [{ roles: ["registrar"], entities: [{ roles: ["abuse"], vcardArray: ["vcard", [["fn", {}, "text", "Abuse desk"], ["email", {}, "text", "abuse@registrar.example"]]] }] }] }));
    return new Response("{}", { status: 404 });
  };
  const r = await rdapLookup("login.evil-example.com", fx);
  assert.equal(r.status, 200);
  const b = r.body;
  assert.equal(b.name, "evil-example.com"); assert.equal(b.registrar, "Example Registrar, Inc."); assert.equal(b.ageDays, 3);
  assert.deepEqual(b.nameservers, ["ns1.example-dns.com"]); assert.equal(b.dnssec, false);
  assert.equal(b.abuse.email, "abuse@registrar.example");
  assert.ok(!JSON.stringify(b).includes("person@example.org") && !JSON.stringify(b).includes("Private Person"), "registrant details are never returned");
  const nf = await rdapLookup("nothing-here.com", async (url) => BOOT[url.split("/").pop()] ? new Response(JSON.stringify(BOOT[url.split("/").pop()])) : new Response("", { status: 404 }));
  assert.equal(nf.body.found, false);
  const bad = await rdapLookup("not a domain", fx); assert.equal(bad.status, 400);
});

test("an IP lookup gives the network, owner and abuse contact", () => {
  const s = summarise({ type: "ip", value: "8.8.8.8" }, { name: "GOGL", handle: "NET-8-8-8-0-2", startAddress: "8.8.8.0", endAddress: "8.8.8.255", cidr0_cidrs: [{ v4prefix: "8.8.8.0", length: 24 }], country: "US",
    entities: [{ roles: ["registrant"], vcardArray: ["vcard", [["fn", {}, "text", "Google LLC"], ["kind", {}, "text", "org"]]], entities: [{ roles: ["abuse"], vcardArray: ["vcard", [["fn", {}, "text", "Abuse"], ["email", {}, "text", "network-abuse@google.com"]]] }] }] }, "https://rdap.arin.net/registry/ip/8.8.8.8");
  assert.equal(s.org, "Google LLC"); assert.deepEqual(s.cidrs, ["8.8.8.0/24"]); assert.equal(s.abuse.email, "network-abuse@google.com");
});

test("a registrar link to an IP address or a port is never followed", async () => {
  for (const href of ["https://10.0.0.1/domain/x.com", "https://rdap.registrar.example:8443/domain/x.com", "https://user:pw@rdap.registrar.example/domain/x.com", "http://rdap.registrar.example/domain/x.com"]) {
    const asked = [];
    const fx = async (url) => { asked.push(url); const name = url.split("/").pop(); if (BOOT[name]) return new Response(JSON.stringify(BOOT[name]));
      if (url.includes("verisign")) return new Response(JSON.stringify({ ldhName: "X.COM", links: [{ rel: "related", type: "application/rdap+json", href }] }));
      return new Response("{}", { status: 404 }); };
    await rdapLookup("x.com", fx);
    assert.ok(!asked.includes(href), href);
  }
});
