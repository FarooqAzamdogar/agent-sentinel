"""Secrets of cryptocurrency wallets and payment numbers, recognised by their checksums (0.39).

* A BIP-39 seed phrase: 12, 15, 18, 21 or 24 words of the BIP-39 English list
  in a row whose checksum (the first bits of the SHA-256 of the entropy) holds.
  A run of list words is read from each of its ends (SEED_REACH words in), so
  a phrase among a few list words ("wallet", "phrase" and the like are on the
  list) is found; one in the middle of a long run of list words is not.
* A Bitcoin private key in Wallet Import Format, and an extended private key
  (xprv, tprv and the SLIP-132 forms), both in Base58Check.
* Payment numbers, only where secrets.payment_numbers is on: card numbers that
  pass the Luhn check and start like a card brand, and IBANs whose mod-97
  check holds.

Each check is a pure function of the text. The word list is BIP-39's English
list (github.com/bitcoin/bips, bip-0039/english.txt, SHA-256
2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda), by Marek
Palatinus, Pavol Rusnak, Aaron Voisine and Sean Bowe, under the MIT License.
"""

from __future__ import annotations

import re

SEED_PHRASE = "seed phrase"
WIF_KEY = "WIF private key"
EXTENDED_KEY = "extended private key"
CARD_NUMBER = "card number"
IBAN = "IBAN"

_BIP39_ENGLISH = """
abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid
acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice
aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all
alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient
anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple
approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact
artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction
audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor
bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach
bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better
between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind
blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss
bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli
broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden
burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can
canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case
cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census
century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry
chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil
claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud
clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort
comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral
core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash
crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise
crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle
dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline
decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend
deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram
dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover
disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain
donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive
drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo
ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator
elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy
enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal
equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve
exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand
expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame
family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee
feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger
finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor
flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward
fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun
funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate
gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad
glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel
gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt
guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have
hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire
history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover
hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore
ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index
indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input
inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue
item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior
junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife
knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn
lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard
lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live
lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar
lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion
manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum
maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry
mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss
mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning
mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must
mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither
nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose
notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious
occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open
opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor
outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel
panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace
peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical
piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate
play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position
possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent
price pride primary print priority prison private prize problem process produce profit program project promote proof
property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity
purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race
rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real
reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject
relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report
require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm
rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust
rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle
sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan
scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat
second secret section security seed seek segment select sell seminar senior sense sentence series service session
settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot
shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver
similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep
slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow
soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup
source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split
spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs
stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove
strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer
sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect
sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle
tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text
thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt
timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone
tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track
trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip
trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve
twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy
uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge
usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast
vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory
video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote
voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear
weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width
wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool
word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone
zoo
"""
WORD_LIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
_INDEX: dict[str, int] | None = None


def word_index() -> dict[str, int]:
    """BIP-39's English words, each with its place in the list (0 to 2047). Built when first needed."""
    global _INDEX
    if _INDEX is None:
        _INDEX = {word: place for place, word in enumerate(_BIP39_ENGLISH.split())}
    return _INDEX


# ---- seed phrases ----------------------------------------------------------------

PHRASE_LENGTHS = (24, 21, 18, 15, 12)  # longest first: a 24-word phrase is reported whole
SEED_REACH = 8  # a phrase may start this many words after a run's start, or end this many before its end
MAX_SEED_WINDOWS = 20_000  # word windows checked in one text; past it the rest of the text is not read
_WORD = re.compile(r"[A-Za-z]+")
# What may stand between two words of a phrase: spaces, commas, a line break, and a number ("1. abandon 2. ...").
_BETWEEN = re.compile(r"[\s,;]{0,8}(?:[0-9]{1,2}[.):]?[\s,;]{0,8})?")


def _checksum_holds(places: list[int]) -> bool:
    """Whether the words at `places` make a BIP-39 phrase: 11 bits a word, the last length/3 bits a checksum."""
    bits = 11 * len(places)
    check_bits = bits // 33
    entropy_bits = bits - check_bits
    number = 0
    for place in places:
        number = (number << 11) | place
    entropy = (number >> check_bits).to_bytes(entropy_bits // 8, "big")
    import hashlib  # here, not at the top: the hook loads this module for every call, and few need it

    return hashlib.sha256(entropy).digest()[0] >> (8 - check_bits) == number & ((1 << check_bits) - 1)


def _runs(text: str) -> list[list[tuple[int, int, int]]]:
    """Runs of at least 12 list words with only spaces, commas or numbering between them: (place, start, end)."""
    index = word_index()
    runs: list[list[tuple[int, int, int]]] = []
    run: list[tuple[int, int, int]] = []
    for match in _WORD.finditer(text):
        place = index.get(match.group().lower())
        if place is not None and run and _BETWEEN.fullmatch(text, run[-1][2], match.start()):
            run.append((place, match.start(), match.end()))
            continue
        if len(run) >= PHRASE_LENGTHS[-1]:
            runs.append(run)
        run = [(place, match.start(), match.end())] if place is not None else []
    if len(run) >= PHRASE_LENGTHS[-1]:
        runs.append(run)
    return runs


def _starts(size: int, length: int) -> list[int]:
    """Where a phrase of `length` words may start in a run of `size`: near either end of it."""
    last = size - length
    near_start = range(0, min(SEED_REACH, last) + 1)
    near_end = range(max(last - SEED_REACH, SEED_REACH + 1), last + 1)
    return [*near_start, *near_end]


def seed_phrases(text: str) -> list[tuple[int, int]]:
    """Where `text` holds a BIP-39 seed phrase: (start, end) of each. A run in the list's own order
    (a copy of the word list), or of one word only, is not one."""
    if len(text) < 47:  # twelve words of three letters and the spaces between them
        return []
    # A first pass in few steps: twelve list words in a row, whatever stands between them. Most text has none.
    index = word_index()
    words = _WORD.findall(text.lower())
    if len(words) < PHRASE_LENGTHS[-1]:
        return []
    if "1" * PHRASE_LENGTHS[-1] not in "".join(["1" if word in index else "0" for word in words]):
        return []
    if len(index.keys() & set(words)) < 2:  # one list word over and over ("word word word ...")
        return []
    found: list[tuple[int, int]] = []
    budget = MAX_SEED_WINDOWS
    for run in _runs(text):
        places = [place for place, _, _ in run]
        taken_until = -1
        for length in PHRASE_LENGTHS:
            if length > len(run):
                continue
            for first in _starts(len(run), length):
                if first <= taken_until or budget <= 0:
                    continue
                budget -= 1
                window = places[first:first + length]
                # One word over and over is no phrase ("word word word ..."), and the list's own order is a
                # copy of the list: neither is checked.
                if len(set(window)) < 2 or all(a < b for a, b in zip(window, window[1:])):
                    continue
                if _checksum_holds(window):
                    found.append((run[first][1], run[first + length - 1][2]))
                    taken_until = first + length - 1
        if budget <= 0:
            break
    return sorted(found)


# ---- Base58Check keys -----------------------------------------------------------

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_VALUE = {char: value for value, char in enumerate(BASE58_ALPHABET)}
BASE58_CHARS = "1-9A-HJ-NP-Za-km-z"  # for a regex character class


def base58check(text: str) -> bytes | None:
    """The payload of a Base58Check text (without its 4 checksum bytes), or None if it is not one."""
    number = 0
    for char in text:
        value = _BASE58_VALUE.get(char)
        if value is None:
            return None
        number = number * 58 + value
    zeros = len(text) - len(text.lstrip("1"))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    data = b"\0" * zeros + body
    if len(data) < 5:
        return None
    payload, checksum = data[:-4], data[-4:]
    import hashlib  # see _checksum_holds

    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        return None
    return payload


def wif_key(text: str) -> bool:
    """A Bitcoin private key in Wallet Import Format (mainnet): 0x80, 32 key bytes, 0x01 if compressed."""
    payload = base58check(text)
    if payload is None or payload[:1] != b"\x80":
        return False
    return len(payload) == 33 or (len(payload) == 34 and payload[-1] == 1)


# BIP-32 and SLIP-132 version bytes of extended private keys: xprv, yprv, zprv, Yprv, Zprv and the testnet ones.
EXTENDED_PRIVATE_VERSIONS = frozenset(bytes.fromhex(version) for version in (
    "0488ade4", "049d7878", "04b2430c", "0295b005", "02aa7a99",
    "04358394", "044a4e28", "045f18bc", "024285b5", "02575048",
))


def extended_private_key(text: str) -> bool:
    """A BIP-32 extended private key: 78 bytes with a private-key version, the key part starting with 0."""
    payload = base58check(text)
    return (payload is not None and len(payload) == 78 and payload[:4] in EXTENDED_PRIVATE_VERSIONS
            and payload[45] == 0)


# ---- payment numbers (secrets.payment_numbers) ------------------------------------------

_CARD_PREFIX = re.compile(r"4|5[1-5]|2(2[2-9][1-9]|2[3-9]|[3-6]|7[01]|720)|3[47]|3(0[0-5]|[689])|6(011|2|4[4-9]|5)|35(2[89]|[3-8])")


def card_number(text: str) -> bool:
    """13 to 19 digits (spaces or dashes between groups) that start like a card brand and pass the Luhn check."""
    separators = {char for char in text if not char.isdigit()}
    if len(separators) > 1:
        return False
    digits = [int(char) for char in text if char.isdigit()]
    if not 13 <= len(digits) <= 19 or not _CARD_PREFIX.match("".join(map(str, digits[:4]))):
        return False
    if len(set(digits)) == 1:  # 4444 4444 4444 4448 is not one digit; 4444 4444 4444 4444 is no card
        return False
    total = 0
    for position, digit in enumerate(reversed(digits)):
        if position % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


IBAN_COUNTRIES = frozenset("""
AD AE AL AT AZ BA BE BG BH BI BR BY CH CR CY CZ DE DJ DK DO EE EG ES FI FK FO FR GB GE GI GL GR GT HN HR HU IE IL
IQ IS IT JO KW KZ LB LC LI LT LU LV LY MC MD ME MK MN MR MT MU NI NL NO OM PK PL PS PT QA RO RS RU SA SC SD SE SI
SK SM SO ST SV TL TN TR UA VA VG XK YE
""".split())


def iban(text: str) -> bool:
    """An IBAN: a country that uses them, two check digits, 11 to 30 letters and digits, and mod 97 giving 1."""
    compact = text.replace(" ", "").upper()
    if not 15 <= len(compact) <= 34 or compact[:2] not in IBAN_COUNTRIES or not compact[2:4].isdigit():
        return False
    moved = compact[4:] + compact[:4]
    number = "".join(str(int(char, 36)) for char in moved)
    return int(number) % 97 == 1
