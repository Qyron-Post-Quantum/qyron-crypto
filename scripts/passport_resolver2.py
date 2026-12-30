#!/usr/bin/env python3
"""Second, independent Passport resolver for cross-checking the TypeScript one (PASSPORT_ANCHOR_SPEC.md in qyron-docs).

It shares no code with it: own Keccak-256, own ABI codec, own state machine, and OpenSSL (3.5 or later) for ML-DSA-44.
Usage: PASSPORT_VECTORS=/tmp/v.json pnpm exec vitest run tests/passport.test.ts
       python3 scripts/passport_resolver2.py /tmp/v.json
"""
import json, os, subprocess, sys, tempfile
from functools import lru_cache

M = (1 << 64) - 1
DAY = 86400
rol = lambda x, n: ((x << n) | (x >> (64 - n))) & M if n else x


def keccak(data):
    rate, st = 136, [[0] * 5 for _ in range(5)]
    data = bytearray(data) + b"\x01"
    data += b"\0" * (-len(data) % rate)
    data[-1] |= 0x80
    for off in range(0, len(data), rate):
        for i in range(rate // 8):
            st[i % 5][i // 5] ^= int.from_bytes(data[off + 8 * i:off + 8 * i + 8], "little")
        lfsr = 1
        for _ in range(24):
            c = [st[x][0] ^ st[x][1] ^ st[x][2] ^ st[x][3] ^ st[x][4] for x in range(5)]
            d = [c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            st = [[st[x][y] ^ d[x] for y in range(5)] for x in range(5)]
            x, y, cur = 1, 0, st[1][0]
            for t in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                cur, st[x][y] = st[x][y], rol(cur, (t + 1) * (t + 2) // 2 % 64)
            st = [[st[x][y] ^ (~st[(x + 1) % 5][y] & st[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
            for j in range(7):
                if lfsr & 1:
                    st[0][0] ^= 1 << ((1 << j) - 1)
                lfsr = (lfsr << 1) ^ (0x171 if lfsr & 0x80 else 0)
    return b"".join(st[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
keccak = lru_cache(maxsize=None)(keccak)
b = lambda h: bytes.fromhex(h[2:])
w = lambda n: int(n).to_bytes(32, "big")
aw = lambda h: b(h).rjust(32, b"\0")  # address word
ZERO = b"\0" * 32

SPKI = bytes.fromhex("30820532300b06096086480165030403110382052100")  # ML-DSA-44 SubjectPublicKeyInfo prefix
OPENSSL = os.environ.get("OPENSSL", "openssl")


@lru_cache(maxsize=None)
def pq_verify(pk, msg, sig):
    with tempfile.TemporaryDirectory() as d:
        for n, v in (("k", SPKI + pk), ("m", msg), ("s", sig)):
            with open(f"{d}/{n}", "wb") as f:
                f.write(v)
        p = subprocess.run([OPENSSL, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", f"{d}/k", "-rawin", "-in", f"{d}/m", "-sigfile", f"{d}/s"], capture_output=True)
        out = p.stdout + p.stderr
        if b"Verified Successfully" in out and p.returncode == 0:
            return True
        if b"Verification Failure" in out:
            return False
        raise RuntimeError(out.decode()[:300])


def degenerate(pk):
    big = 0
    for i in range(4):
        row = int.from_bytes(pk[32 + 320 * i:32 + 320 * (i + 1)], "little")
        for j in range(256):
            t = ((row >> (10 * j)) & 1023) << 13
            big += min(t, 8380417 - t) > 95232
    return big < 512


class Bad(Exception):
    """This record is not valid."""


class Unverifiable(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Unverifiable(why)


FIELDS = [("version", 1), ("kind", 1), ("chainId", 32), ("anchor", 20), ("registry", 20), ("agentId", 32), ("owner", 20), ("wallet", 20), ("successor", 20), ("successorWallet", 20),
          ("prev", 32), ("lineage", 4), ("keyVersion", 4), ("epoch", 8), ("expiresAt", 8), ("target", 32)]


def decode(rec):
    """Parses only the one canonical layout: every offset, length and padding byte is fixed."""
    if len(rec) > 8192:
        raise Bad
    word = lambda p: int.from_bytes(take(p, 32), "big")

    def take(p, n):
        if p + n > len(rec):
            raise Bad
        return rec[p:p + n]

    def tail(p):
        n = word(p)
        pad = -n % 32
        if n > 8192 or any(take(p + 32 + n, pad)):
            raise Bad
        return take(p + 32, n), p + 32 + n + pad

    if word(0) != 0x60:
        raise Bad
    x, p = {}, 0x60
    for name, width in FIELDS:
        v = take(p, 32)
        if any(v[:32 - width]):
            raise Bad
        x[name] = v if width == 32 and name in ("prev", "target") else int.from_bytes(v, "big")
        p += 32
    if word(p) != 17 * 32:
        raise Bad
    x["rawPk"], end = tail(p + 32)
    offs = []
    for i in (1, 2):
        offs.append(word(32 * i) == end)
        sig, end = tail(end)
        x["activeSig" if i == 1 else "newSig"] = sig
    if not all(offs) or end != len(rec):
        raise Bad
    a_end = word(32)
    x["hash"] = keccak(b"QYRON-PASSPORT-V1" + w(32) + rec[0x60:a_end])
    return x


E, RN, UW, UF, RO, EI, ET, FR, RV, RR, RC, RX, PA = range(1, 14)
NAMES = ["", "ENROLL", "RENEW", "UPDATE_WALLET", "UNFREEZE", "ROTATE", "ENDORSE_INTENT", "ENDORSED_TRANSFER", "FREEZE", "REVOKE"]
NAMES += ["RESET_REQUEST", "RESET_CANCEL", "RESET_CONTEST", "PAYMENT"]


class Resolver:
    def __init__(self, ctx, budget):
        self.ctx, self.budget = {k: int(v, 16) if isinstance(v, str) and v.startswith("0x") else int(v) for k, v in ctx.items()}, budget
        self.ctx_words = w(self.ctx["chainId"]) + w(self.ctx["anchor"]) + w(self.ctx["agentId"])
        self.owner = self.wallet = 0
        self.minted = False
        self.lanes = {True: [0, ZERO], False: [0, ZERO]}
        self.lineage = self.key_version = self.epoch = self.expires = 0
        self.origin = self.transition = None
        self.last, self.pk = ZERO, b""
        self.frozen = self.revoked = self.owner_stale = self.wallet_stale = self.contested = False
        self.intent = self.reset = self.payment = None
        self.rejected = 0

    def tick(self, now):
        q = self.reset
        if q and now >= q["ready"]:
            self.lineage += 1
            self.key_version = 1
            self.epoch += 1
            self.origin = self.transition = "RESET"
            self.last, self.pk, self.expires, self.contested = q["id"], q["pk"], q["expires"], q["contested"]
            self.frozen = self.revoked = self.owner_stale = self.wallet_stale = False
            self.intent = self.reset = None

    def on_transfer(self, src, dst, now, glued):
        need(src == self.owner and (src or dst), "TRANSFER_GAP")
        need(not src or not dst or not self.wallet, "WALLET_CLEAR_MISSING")
        self.owner = dst
        if not src:
            self.minted, self.wallet = True, dst
        if not self.lineage:
            return
        self.owner_stale, self.reset = True, None
        self.epoch += 1
        i = self.intent
        good = i and dst == i["successor"] and now < i["deadline"] and (i["step"] == 0 or i["step"] == 1 and glued)
        if good:
            i["step"] = 2 if i["wallet"] else 3
        else:
            self.intent = None

    def on_wallet(self, wallet):
        need(self.owner, "WALLET_GAP")
        if wallet == self.wallet:
            return
        self.wallet = wallet
        if not self.lineage:
            return
        self.wallet_stale, self.reset = True, None
        self.epoch += 1
        i = self.intent
        if i and i["step"] == 0 and not wallet:
            i["step"] = 1
        elif i and i["step"] == 2 and wallet == i["wallet"]:
            i["step"] = 3
        else:
            self.intent = None

    def on_anchor(self, ev):
        own, lane = ev["ownerLane"], self.lanes[ev["ownerLane"]]
        need(int(ev["index"]) == lane[0], "ANCHOR_GAP")
        rec = b(ev["record"])
        head = keccak(lane[1] + self.ctx_words + w(own) + w(ev["index"]) + aw(ev["sender"]) + aw(ev["owner"]) + aw(ev["agentWallet"]) + w(ev["timestamp"]) + keccak(rec))
        need(head == b(ev["head"]), "ANCHOR_HEAD")
        need(int(ev["owner"], 16) == self.owner and (not own or int(ev["sender"], 16) == self.owner), "OWNER_GAP")
        need(int(ev["agentWallet"], 16) == self.wallet, "WALLET_GAP")
        lane[0] += 1
        lane[1] = head
        try:
            self.apply(decode(rec), own, int(ev["timestamp"]))
        except Bad:
            self.rejected += 1

    def signed(self, pk, x, sig):
        need(self.budget > 0, "VERIFICATION_LIMIT")
        self.budget -= 1
        if not pq_verify(pk, x["hash"], sig):
            raise Bad

    def apply(self, x, own, now):
        def req(*conds):
            if not all(conds):
                raise Bad

        k, c = x["kind"], self.ctx
        req(x["version"] == 1, E <= k <= PA, x["chainId"] == c["chainId"], x["anchor"] == c["anchor"], x["registry"] == c["identityRegistry"], x["agentId"] == c["agentId"])
        req(k == FR or own == (k in (E, RN, UW, UF, RO, EI, ET, RR, PA)))
        req(x["lineage"] == self.lineage, x["keyVersion"] == self.key_version)
        req(x["owner"] == self.owner, x["wallet"] == self.wallet)
        req(x["successor"] if k in (EI, PA) else not x["successor"], k == EI or not x["successorWallet"])
        if k not in (RC, RX):
            req(x["prev"] == self.last, x["epoch"] == self.epoch)
        old_sig = k in (RN, UW, UF, RO, EI, RV, RC, RX, PA) or (k == FR and not own)
        new_sig = k in (E, RO, ET, RR)
        req(len(x["rawPk"]) == (1312 if new_sig or k == EI else 0), len(x["activeSig"]) == 2420 * old_sig, len(x["newSig"]) == 2420 * new_sig)

        exp, year = x["expiresAt"], 365 * DAY
        window = {E: (now, year), RN: (max(now, self.expires), now + year - max(now, self.expires)), ET: (now, year), EI: (now, 30 * DAY), RR: (now + 30 * DAY, year),
                  PA: (now, min(90 * DAY, self.expires - now))}.get(k)
        req(window[0] < exp <= window[0] + window[1] if window else exp == 0)

        # State rules
        clean = not self.owner_stale and not self.wallet_stale
        q, i = self.reset, self.intent
        req((self.lineage == 0) == (k == E))
        if k in (RC, RX):
            req(k == RX or not self.revoked, q, x["target"] == (q or {}).get("id"))
            req(not self.owner_stale if k == RC else not q["contested"])
        elif k == PA:
            req(not self.revoked, clean, not self.frozen, x["target"] == (self.payment["id"] if self.payment else ZERO))
        elif k == ET:
            req(not self.revoked, i, i and i["step"] == 3, i and now < i["deadline"], i and x["target"] == i["id"], i and x["rawPk"] == i["pk"])
        else:
            req(x["target"] == ZERO, k == RR or not self.revoked)
            req({E: True, RR: not q and x["rawPk"] != self.pk, FR: not self.frozen, RV: True, RN: clean and not self.frozen, UF: clean and self.frozen,
                 EI: not self.owner_stale and not self.frozen and x["rawPk"] != self.pk,
                 UW: not self.owner_stale and self.wallet_stale, RO: clean and x["rawPk"] != self.pk}[k])
        req(not x["rawPk"] or not degenerate(x["rawPk"]))
        if old_sig:
            self.signed(self.pk, x, x["activeSig"])
        if new_sig:
            self.signed(x["rawPk"], x, x["newSig"])

        # Effects
        if k == PA:
            self.payment = dict(id=x["hash"], to=x["successor"], expires=exp, epoch=self.epoch)
            return
        if k == RR:
            self.reset = dict(id=x["hash"], pk=x["rawPk"], ready=now + 30 * DAY, expires=exp, contested=False)
            return
        if k == RX:
            q["contested"] = True
            return
        if k == EI:
            self.intent = dict(id=x["hash"], successor=x["successor"], wallet=x["successorWallet"], pk=x["rawPk"], deadline=exp, step=0)
        elif k != RC:
            self.intent = None
        if k in (RC, RN, UW, UF, RO, ET):
            self.reset = None
        if k in (UW, UF, RO, ET, FR, RV, E) or (k == RN and now >= self.expires):
            self.epoch += 1
        if k in (RO, ET, E):
            self.pk = x["rawPk"]
            self.key_version += 1
        if k in (E, RN, ET):
            self.expires = exp
        if k == E:
            self.lineage, self.origin = 1, "GENESIS"
        if k in (UW, ET):
            self.wallet_stale = False
        if k == ET:
            self.owner_stale = False
        if k in (FR, UF):
            self.frozen = k == FR
        if k == RV:
            self.revoked = True
        self.last, self.transition = x["hash"], NAMES[k]

    def status(self, now):
        for name, hit in (("NOT_FOUND", not self.owner and not self.minted), ("BURNED", not self.owner), ("NOT_ENROLLED", not self.lineage), ("REVOKED", self.revoked),
                          ("OWNER_CHANGED", self.owner_stale), ("FROZEN", self.frozen), ("WALLET_CHANGED", self.wallet_stale), ("EXPIRED", now >= self.expires)):
            if hit:
                return name
        return "ACTIVE"


def resolve(v):
    ctx, h, lim = v["context"], v["history"], v["limits"]
    cp, evs = h["checkpoint"], h["events"]
    need(h["registryHistory"] != "INCOMPLETE", "REGISTRY_HISTORY_INCOMPLETE")
    need(h["registryHistory"] == "PROVIDERS_AGREE" or lim["allowSingleProvider"], "SINGLE_PROVIDER")
    need(int(cp["registryImplementation"], 16) == int(ctx["registryImplementation"], 16), "REGISTRY_CHANGED")
    need(len(evs) <= lim["maxEvents"], "EVENT_LIMIT")
    r, before = Resolver(ctx, lim["maxVerifications"]), None
    end, now = int(cp["block"]), int(cp["timestamp"])
    for ev in evs:
        blk, ts, pos = int(ev["block"]), int(ev["timestamp"]), (ev["txIndex"], ev["logIndex"])
        cur = (blk, ts, pos, ev["blockHash"].lower())
        glued = False
        if before:
            if blk == before[0]:
                need(pos[0] >= before[2][0] and pos[1] > before[2][1], "EVENT_ORDER")
                need(cur[3] == before[3] and ts == before[1], "BLOCK_MISMATCH")
                glued = pos == (before[2][0], before[2][1] + 1)
            else:
                need(blk > before[0] and ts >= before[1], "EVENT_ORDER")
        need(blk <= end and ts <= now, "BEYOND_CHECKPOINT")
        need(blk != end or (cur[3] == cp["blockHash"].lower() and ts == now), "BLOCK_MISMATCH")
        if r.intent and r.intent["step"] == 1 and not (glued and ev["type"] == "transfer"):
            r.intent = None
        before = cur
        r.tick(ts)
        if ev["type"] == "transfer":
            r.on_transfer(int(ev["from"], 16), int(ev["to"], 16), ts, glued)
        elif ev["type"] == "wallet":
            r.on_wallet(int(ev["wallet"], 16))
        else:
            r.on_anchor(ev)
    if r.intent and r.intent["step"] == 1:
        r.intent = None
    r.tick(now)
    need(r.owner == int(cp["owner"], 16), "OWNER_MISMATCH")
    need(r.wallet == int(cp["agentWallet"], 16), "WALLET_MISMATCH")
    for lane, name in ((True, "ownerLane"), (False, "relayLane")):
        need(r.lanes[lane] == [int(cp[name]["count"]), b(cp[name]["head"])], "ANCHOR_INCOMPLETE")
    return r, r.status(now)


def summary(v):
    try:
        r, status = resolve(v)
    except Unverifiable as e:
        return {"status": "UNVERIFIABLE", "reason": str(e)}
    h = lambda x: "0x" + x.hex()
    q, i, p = r.reset, r.intent, r.payment
    return dict(status=status, owner=r.owner, wallet=r.wallet, lineage=r.lineage, keyVersion=r.key_version, epoch=r.epoch, origin=r.origin, lastTransition=r.transition,
                last=h(r.last), pk=h(r.pk), expiresAt=r.expires, frozen=r.frozen, revoked=r.revoked, ownerStale=r.owner_stale, walletStale=r.wallet_stale,
                contested=r.contested, rejected=r.rejected, ownerLane=[r.lanes[True][0], h(r.lanes[True][1])], relayLane=[r.lanes[False][0], h(r.lanes[False][1])],
                reset=q and [h(q["id"]), q["ready"], q["expires"], q["contested"]], intent=i and [h(i["id"]), i["step"], i["deadline"]],
                payment=p and [h(p["id"]), p["to"], p["expires"], p["epoch"]],
                binding="NONE" if not r.lineage or not r.wallet else "BOUND" if status == "ACTIVE" else "INACTIVE")


def expected(res):
    if res["status"] == "UNVERIFIABLE":
        return {"status": "UNVERIFIABLE", "reason": res["reason"]}
    s = res["state"]
    q, i, p = s["reset"], s["intent"], s["payment"]
    lane = lambda n: [int(s[n]["count"]), s[n]["head"].lower()]
    return dict(status=res["status"], owner=int(s["owner"], 16), wallet=int(s["wallet"], 16), lineage=s["lineage"], keyVersion=s["keyVersion"], epoch=int(s["epoch"]),
                origin=s["origin"], lastTransition=s["lastTransition"], last=s["last"], pk=s["pk"].lower(), expiresAt=int(s["expiresAt"]), frozen=s["frozen"], revoked=s["revoked"],
                ownerStale=s["ownerStale"], walletStale=s["walletStale"], contested=s["contested"], rejected=s["rejectedRecords"], ownerLane=lane("ownerLane"),
                relayLane=lane("relayLane"), reset=q and [q["id"], int(q["readyAt"]), int(q["expiresAt"]), q["contested"]],
                intent=i and [i["id"], ["SIGNED", "CLEARING", "TRANSFERRED", "READY"].index(i["phase"]), int(i["deadline"])],
                payment=p and [p["id"], int(p["payTo"], 16), int(p["expiresAt"]), int(p["epoch"])], binding=res["walletBinding"])


def main():
    vectors, bad = json.load(open(sys.argv[1])), 0
    for n, v in enumerate(vectors):
        got, want = summary(v), expected(v["result"])
        if got != want:
            bad += 1
            print("MISMATCH", n, {k: (str(got.get(k))[:80], str(want.get(k))[:80]) for k in {*got, *want} if got.get(k) != want.get(k)})
    statuses = {}
    for v in vectors:
        key = v["result"].get("reason") or v["result"]["status"]
        statuses[key] = statuses.get(key, 0) + 1
    print(json.dumps(statuses, sort_keys=True))
    print(f"{len(vectors)} vectors, {bad} mismatches, {pq_verify.cache_info().currsize} distinct signatures checked by {subprocess.run([OPENSSL, 'version'], capture_output=True, text=True).stdout.split(' (')[0]}")
    sys.exit(1 if bad or not vectors else 0)


if __name__ == "__main__":
    main()
