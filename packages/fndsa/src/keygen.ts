/*
 * Key pair generation.
 *
 * This is a port of keygen.c of the reference implementation of Falcon
 * (round 3), which is under the MIT license:
 *
 * Copyright (c) 2017-2019  Falcon Project
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 * Author: Thomas Pornin <thomas.pornin@nccgroup.com>
 *
 * The output is the same as the one of the reference implementation, bit for
 * bit. The differences in the structure are the following ones:
 *
 *  - The integers (32-bit words) are in one work area as in the C code, at
 *    the same offsets: a C pointer is an offset into that Uint32Array here.
 *    The floating-point values, which the C code keeps in the same area, are
 *    in Float64Array of their own.
 *
 *  - A 64-bit intermediate value is a pair of 32-bit words, or a pair of
 *    31-bit limbs (the factors of the binary GCD, which need 33 bits, are
 *    integers in doubles). No BigInt is used.
 */

import { MAX_FG_BITS, MAX_fg_BITS } from "./codec.ts";
import type { Keccak } from "./deps.ts";
import {
  FFT,
  iFFT,
  polyAdd,
  polyAddMuladjFft,
  polyAdjFft,
  polyDivAutoadjFft,
  polyInvnorm2Fft,
  polyMulAutoadjFft,
  polyMulconst,
  polyMulFft,
  polySub,
} from "./fft.ts";
import { computePublic } from "./vrfy.ts";

/*
 * Modular arithmetic.
 *
 * The functions compute modulo a small prime p such that 2^30 < p < 2^31,
 * and the operands are in the 0..p-1 range.
 *
 * The Montgomery representation of x modulo p is x*R mod p, where
 * R = 2^31 mod p. The Montgomery multiplication computes (x*y)/R mod p:
 * the product of two values in the Montgomery representation is in that
 * representation, and the product of such a value and of a plain one is a
 * plain one. p0i is -1/p mod 2^31, and R2 is 2^62 mod p (R in the Montgomery
 * representation).
 */

/**
 * The small primes: three values for each of them.
 *
 *  - p: the prime itself.
 *  - g: a primitive 2048-th root of 1 modulo p.
 *  - s: the inverse of the product of all the previous primes of the table,
 *    modulo p and in the Montgomery representation.
 *
 * All the primes are such that p = 1 mod 2048, they are lower than 2^31, and
 * they are in the decreasing order.
 */
// deno-fmt-ignore
const PRIMES = new Uint32Array([
  2147473409, 383167813, 10239,
  2147389441, 211808905, 471403745,
  2147387393, 37672282, 1329335065,
  2147377153, 1977035326, 968223422,
  2147358721, 1067163706, 132460015,
  2147352577, 1606082042, 598693809,
  2147346433, 2033915641, 1056257184,
  2147338241, 1653770625, 421286710,
  2147309569, 631200819, 1111201074,
  2147297281, 2038364663, 1042003613,
  2147295233, 1962540515, 19440033,
  2147239937, 2100082663, 353296760,
  2147235841, 1991153006, 1703918027,
  2147217409, 516405114, 1258919613,
  2147205121, 409347988, 1089726929,
  2147196929, 927788991, 1946238668,
  2147178497, 1136922411, 1347028164,
  2147100673, 868626236, 701164723,
  2147082241, 1897279176, 617820870,
  2147074049, 1888819123, 158382189,
  2147051521, 25006327, 522758543,
  2147043329, 327546255, 37227845,
  2147039233, 766324424, 1133356428,
  2146988033, 1862817362, 73861329,
  2146963457, 404622040, 653019435,
  2146959361, 1936581214, 995143093,
  2146938881, 1559770096, 634921513,
  2146908161, 422623708, 1985060172,
  2146885633, 1751189170, 298238186,
  2146871297, 578919515, 291810829,
  2146846721, 1114060353, 915902322,
  2146834433, 2069565474, 47859524,
  2146818049, 1552824584, 646281055,
  2146775041, 1906267847, 1597832891,
  2146756609, 1847414714, 1228090888,
  2146744321, 1818792070, 1176377637,
  2146738177, 1118066398, 1054971214,
  2146736129, 52057278, 933422153,
  2146713601, 592259376, 1406621510,
  2146695169, 263161877, 1514178701,
  2146656257, 685363115, 384505091,
  2146650113, 927727032, 537575289,
  2146646017, 52575506, 1799464037,
  2146643969, 1276803876, 1348954416,
  2146603009, 814028633, 1521547704,
  2146572289, 1846678872, 1310832121,
  2146547713, 919368090, 1019041349,
  2146508801, 671847612, 38582496,
  2146492417, 283911680, 532424562,
  2146490369, 1780044827, 896447978,
  2146459649, 327980850, 1327906900,
  2146447361, 1310561493, 958645253,
  2146441217, 412148926, 287271128,
  2146437121, 293186449, 2009822534,
  2146430977, 179034356, 1359155584,
  2146418689, 1517345488, 1790248672,
  2146406401, 1615820390, 1584833571,
  2146404353, 826651445, 607120498,
  2146379777, 3816988, 1897049071,
  2146363393, 1221409784, 1986921567,
  2146355201, 1388081168, 849968120,
  2146336769, 1803473237, 1655544036,
  2146312193, 1023484977, 273671831,
  2146293761, 1074591448, 467406983,
  2146283521, 831604668, 1523950494,
  2146203649, 712865423, 1170834574,
  2146154497, 1764991362, 1064856763,
  2146142209, 627386213, 1406840151,
  2146127873, 1638674429, 2088393537,
  2146099201, 1516001018, 690673370,
  2146093057, 1294931393, 315136610,
  2146091009, 1942399533, 973539425,
  2146078721, 1843461814, 2132275436,
  2146060289, 1098740778, 360423481,
  2146048001, 1617213232, 1951981294,
  2146041857, 1805783169, 2075683489,
  2146019329, 272027909, 1753219918,
  2145986561, 1206530344, 2034028118,
  2145976321, 1243769360, 1173377644,
  2145964033, 887200839, 1281344586,
  2145906689, 1651026455, 906178216,
  2145875969, 1673238256, 1043521212,
  2145871873, 1226591210, 1399796492,
  2145841153, 1465353397, 1324527802,
  2145832961, 1150638905, 554084759,
  2145816577, 221601706, 427340863,
  2145785857, 608896761, 316590738,
  2145755137, 1712054942, 1684294304,
  2145742849, 1302302867, 724873116,
  2145728513, 516717693, 431671476,
  2145699841, 524575579, 1619722537,
  2145691649, 1925625239, 982974435,
  2145687553, 463795662, 1293154300,
  2145673217, 771716636, 881778029,
  2145630209, 1509556977, 837364988,
  2145595393, 229091856, 851648427,
  2145587201, 1796903241, 635342424,
  2145525761, 715310882, 1677228081,
  2145495041, 1040930522, 200685896,
  2145466369, 949804237, 1809146322,
  2145445889, 1673903706, 95316881,
  2145390593, 806941852, 1428671135,
  2145372161, 1402525292, 159350694,
  2145361921, 2124760298, 1589134749,
  2145359873, 1217503067, 1561543010,
  2145355777, 338341402, 83865711,
  2145343489, 1381532164, 641430002,
  2145325057, 1883895478, 1528469895,
  2145318913, 1335370424, 65809740,
  2145312769, 2000008042, 1919775760,
  2145300481, 961450962, 1229540578,
  2145282049, 910466767, 1964062701,
  2145232897, 816527501, 450152063,
  2145218561, 1435128058, 1794509700,
  2145187841, 33505311, 1272467582,
  2145181697, 269767433, 1380363849,
  2145175553, 56386299, 1316870546,
  2145079297, 2106880293, 1391797340,
  2145021953, 1347906152, 720510798,
  2145015809, 206769262, 1651459955,
  2145003521, 1885513236, 1393381284,
  2144960513, 1810381315, 31937275,
  2144944129, 1306487838, 2019419520,
  2144935937, 37304730, 1841489054,
  2144894977, 1601434616, 157985831,
  2144888833, 98749330, 2128592228,
  2144880641, 1772327002, 2076128344,
  2144864257, 1404514762, 2029969964,
  2144827393, 801236594, 406627220,
  2144806913, 349217443, 1501080290,
  2144796673, 1542656776, 2084736519,
  2144778241, 1210734884, 1746416203,
  2144759809, 1146598851, 716464489,
  2144757761, 286328400, 1823728177,
  2144729089, 1347555695, 1836644881,
  2144727041, 1795703790, 520296412,
  2144696321, 1302475157, 852964281,
  2144667649, 1075877614, 504992927,
  2144573441, 198765808, 1617144982,
  2144555009, 321528767, 155821259,
  2144550913, 814139516, 1819937644,
  2144536577, 571143206, 962942255,
  2144524289, 1746733766, 2471321,
  2144512001, 1821415077, 124190939,
  2144468993, 917871546, 1260072806,
  2144458753, 378417981, 1569240563,
  2144421889, 175229668, 1825620763,
  2144409601, 1699216963, 351648117,
  2144370689, 1071885991, 958186029,
  2144348161, 1763151227, 540353574,
  2144335873, 1060214804, 919598847,
  2144329729, 663515846, 1448552668,
  2144327681, 1057776305, 590222840,
  2144309249, 1705149168, 1459294624,
  2144296961, 325823721, 1649016934,
  2144290817, 738775789, 447427206,
  2144243713, 962347618, 893050215,
  2144237569, 1655257077, 900860862,
  2144161793, 242206694, 1567868672,
  2144155649, 769415308, 1247993134,
  2144137217, 320492023, 515841070,
  2144120833, 1639388522, 770877302,
  2144071681, 1761785233, 964296120,
  2144065537, 419817825, 204564472,
  2144028673, 666050597, 2091019760,
  2144010241, 1413657615, 1518702610,
  2143952897, 1238327946, 475672271,
  2143940609, 307063413, 1176750846,
  2143918081, 2062905559, 786785803,
  2143899649, 1338112849, 1562292083,
  2143891457, 68149545, 87166451,
  2143885313, 921750778, 394460854,
  2143854593, 719766593, 133877196,
  2143836161, 1149399850, 1861591875,
  2143762433, 1848739366, 1335934145,
  2143756289, 1326674710, 102999236,
  2143713281, 808061791, 1156900308,
  2143690753, 388399459, 1926468019,
  2143670273, 1427891374, 1756689401,
  2143666177, 1912173949, 986629565,
  2143645697, 2041160111, 371842865,
  2143641601, 1279906897, 2023974350,
  2143635457, 720473174, 1389027526,
  2143621121, 1298309455, 1732632006,
  2143598593, 1548762216, 1825417506,
  2143567873, 620475784, 1073787233,
  2143561729, 1932954575, 949167309,
  2143553537, 354315656, 1652037534,
  2143541249, 577424288, 1097027618,
  2143531009, 357862822, 478640055,
  2143522817, 2017706025, 1550531668,
  2143506433, 2078127419, 1824320165,
  2143488001, 613475285, 1604011510,
  2143469569, 1466594987, 502095196,
  2143426561, 1115430331, 1044637111,
  2143383553, 9778045, 1902463734,
  2143377409, 1557401276, 2056861771,
  2143363073, 652036455, 1965915971,
  2143260673, 1464581171, 1523257541,
  2143246337, 1876119649, 764541916,
  2143209473, 1614992673, 1920672844,
  2143203329, 981052047, 2049774209,
  2143160321, 1847355533, 728535665,
  2143129601, 965558457, 603052992,
  2143123457, 2140817191, 8348679,
  2143100929, 1547263683, 694209023,
  2143092737, 643459066, 1979934533,
  2143082497, 188603778, 2026175670,
  2143062017, 1657329695, 377451099,
  2143051777, 114967950, 979255473,
  2143025153, 1698431342, 1449196896,
  2143006721, 1862741675, 1739650365,
  2142996481, 756660457, 996160050,
  2142976001, 927864010, 1166847574,
  2142965761, 905070557, 661974566,
  2142916609, 40932754, 1787161127,
  2142892033, 1987985648, 675335382,
  2142885889, 797497211, 1323096997,
  2142871553, 2068025830, 1411877159,
  2142861313, 1217177090, 1438410687,
  2142830593, 409906375, 1767860634,
  2142803969, 1197788993, 359782919,
  2142785537, 643817365, 513932862,
  2142779393, 1717046338, 218943121,
  2142724097, 89336830, 416687049,
  2142707713, 5944581, 1356813523,
  2142658561, 887942135, 2074011722,
  2142638081, 151851972, 1647339939,
  2142564353, 1691505537, 1483107336,
  2142533633, 1989920200, 1135938817,
  2142529537, 959263126, 1531961857,
  2142527489, 453251129, 1725566162,
  2142502913, 1536028102, 182053257,
  2142498817, 570138730, 701443447,
  2142416897, 326965800, 411931819,
  2142363649, 1675665410, 1517191733,
  2142351361, 968529566, 1575712703,
  2142330881, 1384953238, 1769087884,
  2142314497, 1977173242, 1833745524,
  2142289921, 95082313, 1714775493,
  2142283777, 109377615, 1070584533,
  2142277633, 16960510, 702157145,
  2142263297, 553850819, 431364395,
  2142208001, 241466367, 2053967982,
  2142164993, 1795661326, 1031836848,
  2142097409, 1212530046, 712772031,
  2142087169, 1763869720, 822276067,
  2142078977, 644065713, 1765268066,
  2142074881, 112671944, 643204925,
  2142044161, 1387785471, 1297890174,
  2142025729, 783885537, 1000425730,
  2142011393, 905662232, 1679401033,
  2141974529, 799788433, 468119557,
  2141943809, 1932544124, 449305555,
  2141933569, 1527403256, 841867925,
  2141931521, 1247076451, 743823916,
  2141902849, 1199660531, 401687910,
  2141890561, 150132350, 1720336972,
  2141857793, 1287438162, 663880489,
  2141833217, 618017731, 1819208266,
  2141820929, 999578638, 1403090096,
  2141786113, 81834325, 1523542501,
  2141771777, 120001928, 463556492,
  2141759489, 122455485, 2124928282,
  2141749249, 141986041, 940339153,
  2141685761, 889088734, 477141499,
  2141673473, 324212681, 1122558298,
  2141669377, 1175806187, 1373818177,
  2141655041, 1113654822, 296887082,
  2141587457, 991103258, 1585913875,
  2141583361, 1401451409, 1802457360,
  2141575169, 1571977166, 712760980,
  2141546497, 1107849376, 1250270109,
  2141515777, 196544219, 356001130,
  2141495297, 1733571506, 1060744866,
  2141483009, 321552363, 1168297026,
  2141458433, 505818251, 733225819,
  2141360129, 1026840098, 948342276,
  2141325313, 945133744, 2129965998,
  2141317121, 1871100260, 1843844634,
  2141286401, 1790639498, 1750465696,
  2141267969, 1376858592, 186160720,
  2141255681, 2129698296, 1876677959,
  2141243393, 2138900688, 1340009628,
  2141214721, 1933049835, 1087819477,
  2141212673, 1898664939, 1786328049,
  2141202433, 990234828, 940682169,
  2141175809, 1406392421, 993089586,
  2141165569, 1263518371, 289019479,
  2141073409, 1485624211, 507864514,
  2141052929, 1885134788, 311252465,
  2141040641, 1285021247, 280941862,
  2141028353, 1527610374, 375035110,
  2141011969, 1400626168, 164696620,
  2140999681, 632959608, 966175067,
  2140997633, 2045628978, 1290889438,
  2140993537, 1412755491, 375366253,
  2140942337, 719477232, 785367828,
  2140925953, 45224252, 836552317,
  2140917761, 1157376588, 1001839569,
  2140887041, 278480752, 2098732796,
  2140837889, 1663139953, 924094810,
  2140788737, 802501511, 2045368990,
  2140766209, 1820083885, 1800295504,
  2140764161, 1169561905, 2106792035,
  2140696577, 127781498, 1885987531,
  2140684289, 16014477, 1098116827,
  2140653569, 665960598, 1796728247,
  2140594177, 1043085491, 377310938,
  2140579841, 1732838211, 1504505945,
  2140569601, 302071939, 358291016,
  2140567553, 192393733, 1909137143,
  2140557313, 406595731, 1175330270,
  2140549121, 1748850918, 525007007,
  2140477441, 499436566, 1031159814,
  2140469249, 1886004401, 1029951320,
  2140426241, 1483168100, 1676273461,
  2140420097, 1779917297, 846024476,
  2140413953, 522948893, 1816354149,
  2140383233, 1931364473, 1296921241,
  2140366849, 1917356555, 147196204,
  2140354561, 16466177, 1349052107,
  2140348417, 1875366972, 1860485634,
  2140323841, 456498717, 1790256483,
  2140321793, 1629493973, 150031888,
  2140315649, 1904063898, 395510935,
  2140280833, 1784104328, 831417909,
  2140250113, 256087139, 697349101,
  2140229633, 388553070, 243875754,
  2140223489, 747459608, 1396270850,
  2140200961, 507423743, 1895572209,
  2140162049, 580106016, 2045297469,
  2140149761, 712426444, 785217995,
  2140137473, 1441607584, 536866543,
  2140119041, 346538902, 1740434653,
  2140090369, 282642885, 21051094,
  2140076033, 1407456228, 319910029,
  2140047361, 1619330500, 1488632070,
  2140041217, 2089408064, 2012026134,
  2140008449, 1705524800, 1613440760,
  2139924481, 1846208233, 1280649481,
  2139906049, 989438755, 1185646076,
  2139867137, 1522314850, 372783595,
  2139842561, 1681587377, 216848235,
  2139826177, 2066284988, 1784999464,
  2139824129, 480888214, 1513323027,
  2139789313, 847937200, 858192859,
  2139783169, 1642000434, 1583261448,
  2139770881, 940699589, 179702100,
  2139768833, 315623242, 964612676,
  2139666433, 331649203, 764666914,
  2139641857, 2118730799, 1313764644,
  2139635713, 519149027, 519212449,
  2139598849, 1526413634, 1769667104,
  2139574273, 551148610, 820739925,
  2139568129, 1386800242, 472447405,
  2139549697, 813760130, 1412328531,
  2139537409, 1615286260, 1609362979,
  2139475969, 1352559299, 1696720421,
  2139455489, 1048691649, 1584935400,
  2139432961, 836025845, 950121150,
  2139424769, 1558281165, 1635486858,
  2139406337, 1728402143, 1674423301,
  2139396097, 1727715782, 1483470544,
  2139383809, 1092853491, 1741699084,
  2139369473, 690776899, 1242798709,
  2139351041, 1768782380, 2120712049,
  2139334657, 1739968247, 1427249225,
  2139332609, 1547189119, 623011170,
  2139310081, 1346827917, 1605466350,
  2139303937, 369317948, 828392831,
  2139301889, 1560417239, 1788073219,
  2139283457, 1303121623, 595079358,
  2139248641, 1354555286, 573424177,
  2139240449, 60974056, 885781403,
  2139222017, 355573421, 1221054839,
  2139215873, 566477826, 1724006500,
  2139150337, 871437673, 1609133294,
  2139144193, 1478130914, 1137491905,
  2139117569, 1854880922, 964728507,
  2139076609, 202405335, 756508944,
  2139062273, 1399715741, 884826059,
  2139045889, 1051045798, 1202295476,
  2139033601, 1707715206, 632234634,
  2139006977, 2035853139, 231626690,
  2138951681, 183867876, 838350879,
  2138945537, 1403254661, 404460202,
  2138920961, 310865011, 1282911681,
  2138910721, 1328496553, 103472415,
  2138904577, 78831681, 993513549,
  2138902529, 1319697451, 1055904361,
  2138816513, 384338872, 1706202469,
  2138810369, 1084868275, 405677177,
  2138787841, 401181788, 1964773901,
  2138775553, 1850532988, 1247087473,
  2138767361, 874261901, 1576073565,
  2138757121, 1187474742, 993541415,
  2138748929, 1782458888, 1043206483,
  2138744833, 1221500487, 800141243,
  2138738689, 413465368, 1450660558,
  2138695681, 739045140, 342611472,
  2138658817, 1355845756, 672674190,
  2138644481, 608379162, 1538874380,
  2138632193, 1444914034, 686911254,
  2138607617, 484707818, 1435142134,
  2138591233, 539460669, 1290458549,
  2138572801, 2093538990, 2011138646,
  2138552321, 1149786988, 1076414907,
  2138546177, 840688206, 2108985273,
  2138533889, 209669619, 198172413,
  2138523649, 1975879426, 1277003968,
  2138490881, 1351891144, 1976858109,
  2138460161, 1817321013, 1979278293,
  2138429441, 1950077177, 203441928,
  2138400769, 908970113, 628395069,
  2138398721, 219890864, 758486760,
  2138376193, 1306654379, 977554090,
  2138351617, 298822498, 2004708503,
  2138337281, 441457816, 1049002108,
  2138320897, 1517731724, 1442269609,
  2138290177, 1355911197, 1647139103,
  2138234881, 531313247, 1746591962,
  2138214401, 1899410930, 781416444,
  2138202113, 1813477173, 1622508515,
  2138191873, 1086458299, 1025408615,
  2138183681, 1998800427, 827063290,
  2138173441, 1921308898, 749670117,
  2138103809, 1620902804, 2126787647,
  2138099713, 828647069, 1892961817,
  2138085377, 179405355, 1525506535,
  2138060801, 615683235, 1259580138,
  2138044417, 2030277840, 1731266562,
  2138042369, 2087222316, 1627902259,
  2138032129, 126388712, 1108640984,
  2138011649, 715026550, 1017980050,
  2137993217, 1693714349, 1351778704,
  2137888769, 1289762259, 1053090405,
  2137853953, 199991890, 1254192789,
  2137833473, 941421685, 896995556,
  2137817089, 750416446, 1251031181,
  2137792513, 798075119, 368077456,
  2137786369, 878543495, 1035375025,
  2137767937, 9351178, 1156563902,
  2137755649, 1382297614, 1686559583,
  2137724929, 1345472850, 1681096331,
  2137704449, 834666929, 630551727,
  2137673729, 1646165729, 1892091571,
  2137620481, 778943821, 48456461,
  2137618433, 1730837875, 1713336725,
  2137581569, 805610339, 1378891359,
  2137538561, 204342388, 1950165220,
  2137526273, 1947629754, 1500789441,
  2137516033, 719902645, 1499525372,
  2137491457, 230451261, 556382829,
  2137440257, 979573541, 412760291,
  2137374721, 927841248, 1954137185,
  2137362433, 1243778559, 861024672,
  2137313281, 1341338501, 980638386,
  2137311233, 937415182, 1793212117,
  2137255937, 795331324, 1410253405,
  2137243649, 150756339, 1966999887,
  2137182209, 163346914, 1939301431,
  2137171969, 1952552395, 758913141,
  2137159681, 570788721, 218668666,
  2137147393, 1896656810, 2045670345,
  2137141249, 358493842, 518199643,
  2137139201, 1505023029, 674695848,
  2137133057, 27911103, 830956306,
  2137122817, 439771337, 1555268614,
  2137116673, 790988579, 1871449599,
  2137110529, 432109234, 811805080,
  2137102337, 1357900653, 1184997641,
  2137098241, 515119035, 1715693095,
  2137090049, 408575203, 2085660657,
  2137085953, 2097793407, 1349626963,
  2137055233, 1556739954, 1449960883,
  2137030657, 1545758650, 1369303716,
  2136987649, 332602570, 103875114,
  2136969217, 1499989506, 1662964115,
  2136924161, 857040753, 4738842,
  2136895489, 1948872712, 570436091,
  2136893441, 58969960, 1568349634,
  2136887297, 2127193379, 273612548,
  2136850433, 111208983, 1181257116,
  2136809473, 1627275942, 1680317971,
  2136764417, 1574888217, 14011331,
  2136741889, 14011055, 1129154251,
  2136727553, 35862563, 1838555253,
  2136721409, 310235666, 1363928244,
  2136698881, 1612429202, 1560383828,
  2136649729, 1138540131, 800014364,
  2136606721, 602323503, 1433096652,
  2136563713, 182209265, 1919611038,
  2136555521, 324156477, 165591039,
  2136549377, 195513113, 217165345,
  2136526849, 1050768046, 939647887,
  2136508417, 1886286237, 1619926572,
  2136477697, 609647664, 35065157,
  2136471553, 679352216, 1452259468,
  2136457217, 128630031, 824816521,
  2136422401, 19787464, 1526049830,
  2136420353, 698316836, 1530623527,
  2136371201, 1651862373, 1804812805,
  2136334337, 326596005, 336977082,
  2136322049, 63253370, 1904972151,
  2136297473, 312176076, 172182411,
  2136248321, 381261841, 369032670,
  2136242177, 358688773, 1640007994,
  2136229889, 512677188, 75585225,
  2136219649, 2095003250, 1970086149,
  2136207361, 1909650722, 537760675,
  2136176641, 1334616195, 1533487619,
  2136158209, 2096285632, 1793285210,
  2136143873, 1897347517, 293843959,
  2136133633, 923586222, 1022655978,
  2136096769, 1464868191, 1515074410,
  2136094721, 2020679520, 2061636104,
  2136076289, 290798503, 1814726809,
  2136041473, 156415894, 1250757633,
  2135996417, 297459940, 1132158924,
  2135955457, 538755304, 1688831340,
]);

/** Reduces a small signed integer modulo p: x must be such that -p < x < p. */
function modpSet(x: number, p: number): number {
  const w = x | 0;
  return (w + (p & (w >> 31))) >>> 0;
}

/** Normalizes a modular integer around 0. */
function modpNorm(x: number, p: number): number {
  return (x - (p & (((x - ((p + 1) >>> 1)) >>> 31) - 1))) | 0;
}

/** -1/p mod 2^31, for an odd p lower than 2^31. */
function modpNinv31(p: number): number {
  let y = (2 - p) | 0;
  y = Math.imul(y, 2 - Math.imul(p, y));
  y = Math.imul(y, 2 - Math.imul(p, y));
  y = Math.imul(y, 2 - Math.imul(p, y));
  y = Math.imul(y, 2 - Math.imul(p, y));
  return -y & 0x7fffffff;
}

/** R = 2^31 mod p. */
function modpR(p: number): number {
  return 0x80000000 - p;
}

/** a + b mod p. */
function modpAdd(a: number, b: number, p: number): number {
  const d = (a + b - p) | 0;
  return d + (p & (d >> 31));
}

/** a - b mod p. */
function modpSub(a: number, b: number, p: number): number {
  const d = (a - b) | 0;
  return d + (p & (d >> 31));
}

/**
 * The Montgomery multiplication modulo p: (a * b) / 2^31 mod p.
 *
 * In the C code: z = a * b, w = ((z * p0i) mod 2^31) * p, and the result is
 * (z + w) >> 31, minus p if it is not lower than p. Here, z >> 31 and
 * w >> 31 are computed from 16-bit halves. As the 31 low bits of z + w are
 * zero, the carry of the sum of their 31 low bits is 1 except if these bits
 * of z are zero.
 */
function modpMontymul(a: number, b: number, p: number, p0i: number): number {
  const a0 = a & 0xffff;
  const a1 = a >>> 16;
  const b0 = b & 0xffff;
  const b1 = b >>> 16;
  const lo = Math.imul(a0, b0) >>> 0;
  const m1 = (Math.imul(a1, b0) + (lo >>> 16)) >>> 0;
  const m2 = (Math.imul(a0, b1) + (m1 & 0xffff)) >>> 0;
  const zh = Math.imul(a1, b1) + (m1 >>> 16) + (m2 >>> 16);
  const zl = Math.imul(a, b);

  const q = Math.imul(zl, p0i) & 0x7fffffff;
  const q0 = q & 0xffff;
  const q1 = q >>> 16;
  const p0 = p & 0xffff;
  const p1 = p >>> 16;
  const wlo = Math.imul(q0, p0) >>> 0;
  const n1 = (Math.imul(q1, p0) + (wlo >>> 16)) >>> 0;
  const n2 = (Math.imul(q0, p1) + (n1 & 0xffff)) >>> 0;
  const wh = Math.imul(q1, p1) + (n1 >>> 16) + (n2 >>> 16);
  const wl = Math.imul(q, p);

  const d = (((zh << 1) | (zl >>> 31)) + ((wh << 1) | (wl >>> 31)) +
    (-(zl & 0x7fffffff) >>> 31) - p) | 0;
  return d + (p & (d >> 31));
}

/** R2 = 2^62 mod p. */
function modpR2(p: number, p0i: number): number {
  // 2^31 mod p (1 in the Montgomery representation), doubled.
  let z = modpR(p);
  z = modpAdd(z, z, p);

  // Five squarings give 2^32 in the Montgomery representation: 2^63 mod p.
  z = modpMontymul(z, z, p, p0i);
  z = modpMontymul(z, z, p, p0i);
  z = modpMontymul(z, z, p, p0i);
  z = modpMontymul(z, z, p, p0i);
  z = modpMontymul(z, z, p, p0i);

  // It is halved modulo p to get 2^62.
  return (z + (p & -(z & 1))) >>> 1;
}

/** 2^(31*x) mod p, for x from 1 to 2^11. */
function modpRx(x: number, p: number, p0i: number, R2: number): number {
  x--;
  let r = R2;
  let z = modpR(p);
  for (let i = 0; (1 << i) <= x; i++) {
    if ((x & (1 << i)) !== 0) {
      z = modpMontymul(z, r, p, p0i);
    }
    r = modpMontymul(r, r, p, p0i);
  }
  return z;
}

/**
 * a / b mod p, by an exponentiation of b to p - 2 (p is prime). It is 0 if
 * b is 0. R is 2^31 mod p.
 */
function modpDiv(
  a: number,
  b: number,
  p: number,
  p0i: number,
  R: number,
): number {
  const e = p - 2;
  let z = R;
  for (let i = 30; i >= 0; i--) {
    z = modpMontymul(z, z, p, p0i);
    const z2 = modpMontymul(z, b, p, p0i);
    z ^= (z ^ z2) & -((e >>> i) & 1);
  }

  // The loop took b, which is a plain value, as a value in the Montgomery
  // representation: z is R^2/b, and two multiplications remove R^2.
  z = modpMontymul(z, 1, p, p0i);
  return modpMontymul(a, z, p, p0i);
}

/** The bit reversal over 10 bits. */
const REV10 = /* @__PURE__ */ (() => {
  const rev = new Uint16Array(1024);
  for (let i = 0; i < 1024; i++) {
    let r = 0;
    for (let j = 0; j < 10; j++) {
      r |= ((i >>> j) & 1) << (9 - j);
    }
    rev[i] = r;
  }
  return rev;
})();

/**
 * Computes the roots for the NTT and the inverse NTT, in the Montgomery
 * representation: t[gm + rev(i)] = g^i mod p and t[igm + rev(i)] =
 * (1/g)^i mod p, for i from 0 to 2^logn - 1, where rev() is the bit
 * reversal over logn bits. g is a primitive 2048-th root of 1 modulo p.
 */
function modpMkgm2(
  t: Uint32Array,
  gm: number,
  igm: number,
  logn: number,
  g: number,
  p: number,
  p0i: number,
): void {
  const n = 1 << logn;

  // g has the order 2048: it is squared to get the order 2n.
  const R2 = modpR2(p, p0i);
  g = modpMontymul(g, R2, p, p0i);
  for (let k = logn; k < 10; k++) {
    g = modpMontymul(g, g, p, p0i);
  }

  const ig = modpDiv(R2, g, p, p0i, modpR(p));
  const k = 10 - logn;
  let x1 = modpR(p);
  let x2 = x1;
  for (let u = 0; u < n; u++) {
    const v = REV10[u << k];
    t[gm + v] = x1;
    t[igm + v] = x2;
    x1 = modpMontymul(x1, g, p, p0i);
    x2 = modpMontymul(x2, ig, p, p0i);
  }
}

/**
 * The NTT of a polynomial, whose coefficients are t[a], t[a + stride],
 * t[a + 2 * stride]...
 */
function modpNTT2(
  t: Uint32Array,
  a: number,
  stride: number,
  gm: number,
  logn: number,
  p: number,
  p0i: number,
): void {
  if (logn === 0) {
    return;
  }
  const n = 1 << logn;
  let ht = n;
  for (let m = 1; m < n; m <<= 1) {
    const dt = ht * stride;
    ht >>= 1;
    const hs = ht * stride;
    for (let u = 0, r = a; u < m; u++, r += dt) {
      const s = t[gm + m + u];
      const end = r + hs;
      for (let r1 = r; r1 < end; r1 += stride) {
        const x = t[r1];
        const y = modpMontymul(t[r1 + hs], s, p, p0i);
        t[r1] = modpAdd(x, y, p);
        t[r1 + hs] = modpSub(x, y, p);
      }
    }
  }
}

/** The inverse NTT of a polynomial. */
function modpINTT2(
  t: Uint32Array,
  a: number,
  stride: number,
  igm: number,
  logn: number,
  p: number,
  p0i: number,
): void {
  if (logn === 0) {
    return;
  }
  const n = 1 << logn;
  let ts = stride;
  for (let m = n; m > 1; m >>= 1) {
    const hm = m >> 1;
    const dt = ts << 1;
    for (let u = 0, r = a; u < hm; u++, r += dt) {
      const s = t[igm + hm + u];
      const end = r + ts;
      for (let r1 = r; r1 < end; r1 += stride) {
        const x = t[r1];
        const y = t[r1 + ts];
        t[r1] = modpAdd(x, y, p);
        t[r1 + ts] = modpMontymul(modpSub(x, y, p), s, p, p0i);
      }
    }
    ts = dt;
  }

  // 1/n in the Montgomery representation is R/n: an integer lower than p.
  const ni = 1 << (31 - logn);
  for (let k = 0, r = a; k < n; k++, r += stride) {
    t[r] = modpMontymul(t[r], ni, p, p0i);
  }
}

/**
 * Given f in the NTT representation modulo p, computes f' of the degree
 * lower than N/2 such that f' = f0^2 - X*f1^2, where f = f0(X^2) +
 * X*f1(X^2), over the first N/2 elements of f.
 */
function modpPolyRecRes(
  t: Uint32Array,
  f: number,
  logn: number,
  p: number,
  p0i: number,
  R2: number,
): void {
  const hn = 1 << (logn - 1);
  for (let u = 0; u < hn; u++) {
    const w0 = t[f + (u << 1)];
    const w1 = t[f + (u << 1) + 1];
    t[f + u] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i);
  }
}

/*
 * Big integers.
 *
 * A big integer is an array of 31-bit words, in the little-endian order;
 * the top bit of each 32-bit element is 0. A negative value is in two's
 * complement.
 */

/**
 * The high word of the 64-bit product of two 32-bit unsigned values. The
 * low word is Math.imul(a, b).
 */
function umulh(a: number, b: number): number {
  const a0 = a & 0xffff;
  const a1 = a >>> 16;
  const b0 = b & 0xffff;
  const b1 = b >>> 16;
  const lo = Math.imul(a0, b0) >>> 0;
  const m1 = (Math.imul(a1, b0) >>> 0) + (lo >>> 16);
  const m2 = (Math.imul(a0, b1) >>> 0) + (m1 & 0xffff);
  return ((Math.imul(a1, b1) >>> 0) + (m1 >>> 16) + (m2 >>> 16)) >>> 0;
}

/** (a * b) >> 31, for two values lower than 2^31. */
function mulh31(a: number, b: number): number {
  return ((umulh(a, b) << 1) | (Math.imul(a, b) >>> 31)) >>> 0;
}

/**
 * A 64-bit accumulator (modulo 2^64) for zintCoReduce() and
 * zintCoReduceMod(): the high word and the low word.
 */
const ACC = new Uint32Array(2);

/**
 * ACC += w * x, where w is a 32-bit unsigned value and x a 64-bit signed
 * value: xl is its low word and xh its high word.
 */
function accMul(w: number, xl: number, xh: number): void {
  const s = ACC[1] + (Math.imul(w, xl) >>> 0);
  const lo = s >>> 0;
  ACC[1] = lo;
  ACC[0] = ACC[0] + umulh(w, xl) + Math.imul(w, xh) + (s - lo) / 4294967296;
}

/**
 * Subtracts b from a if ctl = 1; a is not modified if ctl = 0. The borrow
 * (0 or 1) is returned in both cases.
 */
function zintSub(
  t: Uint32Array,
  a: number,
  b: number,
  len: number,
  ctl: number,
): number {
  let cc = 0;
  const m = -ctl;
  for (let u = 0; u < len; u++) {
    let aw = t[a + u];
    const w = (aw - t[b + u] - cc) | 0;
    cc = w >>> 31;
    aw ^= ((w & 0x7fffffff) ^ aw) & m;
    t[a + u] = aw;
  }
  return cc;
}

/** Multiplies m by x (x < 2^31). The carry word is returned. */
function zintMulSmall(
  t: Uint32Array,
  m: number,
  mlen: number,
  x: number,
): number {
  let cc = 0;
  for (let u = 0; u < mlen; u++) {
    const mw = t[m + u];
    const z = (Math.imul(mw, x) & 0x7fffffff) + cc;
    const w = z & 0x7fffffff;
    t[m + u] = w;
    cc = mulh31(mw, x) + (z - w) / 2147483648;
  }
  return cc;
}

/** Reduces the unsigned big integer d modulo p. */
function zintModSmallUnsigned(
  t: Uint32Array,
  d: number,
  dlen: number,
  p: number,
  p0i: number,
  R2: number,
): number {
  // From the high word: x is multiplied by 2^31, then the word is added.
  let x = 0;
  for (let u = dlen - 1; u >= 0; u--) {
    x = modpMontymul(x, R2, p, p0i);
    let w = (t[d + u] - p) | 0;
    w += p & (w >> 31);
    x = modpAdd(x, w, p);
  }
  return x;
}

/** Reduces the signed big integer d modulo p. Rx is 2^(31*dlen) mod p. */
function zintModSmallSigned(
  t: Uint32Array,
  d: number,
  dlen: number,
  p: number,
  p0i: number,
  R2: number,
  Rx: number,
): number {
  if (dlen === 0) {
    return 0;
  }
  const z = zintModSmallUnsigned(t, d, dlen, p, p0i, R2);
  return modpSub(z, Rx & -(t[d + dlen - 1] >>> 30), p);
}

/**
 * Adds y*s to x, which have len words: the new x has len + 1 words. s is
 * lower than 2^31.
 */
function zintAddMulSmall(
  t: Uint32Array,
  x: number,
  y: number,
  len: number,
  s: number,
): void {
  let cc = 0;
  for (let u = 0; u < len; u++) {
    const yw = t[y + u];
    const z = (Math.imul(yw, s) & 0x7fffffff) + t[x + u] + cc;
    const w = z & 0x7fffffff;
    t[x + u] = w;
    cc = mulh31(yw, s) + (z - w) / 2147483648;
  }
  t[x + len] = cc;
}

/**
 * Normalizes a modular integer around 0: x is replaced by x - p if x > p/2.
 * x and p have len words.
 */
function zintNormZero(
  t: Uint32Array,
  x: number,
  p: number,
  len: number,
): void {
  // x is compared with (p-1)/2, from the high words: r is -1, 0 or 1
  // whether (p-1)/2 is lower than, equal to, or greater than x.
  let r = 0;
  let bb = 0;
  for (let u = len - 1; u >= 0; u--) {
    const wx = t[x + u];
    const wp = (t[p + u] >>> 1) | (bb << 30);
    bb = t[p + u] & 1;
    let cc = (wp - wx) | 0;
    cc = (-cc >>> 31) | -(cc >>> 31);
    r |= cc & ((r & 1) - 1);
  }
  zintSub(t, x, p, len, r >>> 31);
}

/**
 * Rebuilds integers from their RNS representation: the words of each of
 * the num integers (which are xstride words apart, from xx) are its values
 * modulo the first xlen small primes, and they are replaced by the words of
 * the integer. If normalizeSigned is true, the value is normalized around 0.
 * tmp is a work area of xlen words.
 */
function zintRebuildCRT(
  t: Uint32Array,
  xx: number,
  xlen: number,
  xstride: number,
  num: number,
  normalizeSigned: boolean,
  tmp: number,
): void {
  // The first u words of each integer are rebuilt, and the first u words of
  // tmp are the product q of the first u primes.
  t[tmp] = PRIMES[0];
  for (let u = 1; u < xlen; u++) {
    const p = PRIMES[3 * u];
    const s = PRIMES[3 * u + 2];
    const p0i = modpNinv31(p);
    const R2 = modpR2(p, p0i);

    for (let v = 0, x = xx; v < num; v++, x += xstride) {
      // xp = x mod p and xq = (x mod q) mod p: the new value is
      // (x mod q) + q * (s * (xp - xq) mod p).
      const xp = t[x + u];
      const xq = zintModSmallUnsigned(t, x, u, p, p0i, R2);
      const xr = modpMontymul(s, modpSub(xp, xq, p), p, p0i);
      zintAddMulSmall(t, x, tmp, u, xr);
    }

    t[tmp + u] = zintMulSmall(t, tmp, u, p);
  }

  if (normalizeSigned) {
    for (let u = 0, x = xx; u < num; u++, x += xstride) {
      zintNormZero(t, x, tmp, xlen);
    }
  }
}

/** Replaces a by -a if ctl = 1; a is not modified if ctl = 0. */
function zintNegate(t: Uint32Array, a: number, len: number, ctl: number): void {
  let cc = ctl;
  const m = -ctl >>> 1;
  for (let u = 0; u < len; u++) {
    const aw = (t[a + u] ^ m) + cc;
    t[a + u] = aw & 0x7fffffff;
    cc = aw >>> 31;
  }
}

/**
 * Replaces a by (a*xa+b*xb)/(2^31) and b by (a*ya+b*yb)/(2^31): the low
 * bits are dropped. A value which is negative is negated. The returned value
 * is 0 if both values were positive, 1 if the new a was negated, 2 if the
 * new b was negated, and 3 if both were.
 *
 * The coefficients are integers from -2^31 to 2^31 (both included).
 */
function zintCoReduce(
  t: Uint32Array,
  a: number,
  b: number,
  len: number,
  xa: number,
  xb: number,
  ya: number,
  yb: number,
): number {
  const xal = xa >>> 0;
  const xah = Math.floor(xa / 4294967296);
  const xbl = xb >>> 0;
  const xbh = Math.floor(xb / 4294967296);
  const yal = ya >>> 0;
  const yah = Math.floor(ya / 4294967296);
  const ybl = yb >>> 0;
  const ybh = Math.floor(yb / 4294967296);
  let ccal = 0;
  let ccah = 0;
  let ccbl = 0;
  let ccbh = 0;
  for (let u = 0; u < len; u++) {
    const wa = t[a + u];
    const wb = t[b + u];
    ACC[1] = ccal;
    ACC[0] = ccah;
    accMul(wa, xal, xah);
    accMul(wb, xbl, xbh);
    const zal = ACC[1];
    const zah = ACC[0] | 0;
    ACC[1] = ccbl;
    ACC[0] = ccbh;
    accMul(wa, yal, yah);
    accMul(wb, ybl, ybh);
    const zbl = ACC[1];
    const zbh = ACC[0] | 0;
    if (u > 0) {
      t[a + u - 1] = zal & 0x7fffffff;
      t[b + u - 1] = zbl & 0x7fffffff;
    }
    ccal = ((zal >>> 31) | (zah << 1)) >>> 0;
    ccah = zah >> 31;
    ccbl = ((zbl >>> 31) | (zbh << 1)) >>> 0;
    ccbh = zbh >> 31;
  }
  t[a + len - 1] = ccal;
  t[b + len - 1] = ccbl;

  const nega = ccah >>> 31;
  const negb = ccbh >>> 31;
  zintNegate(t, a, len, nega);
  zintNegate(t, b, len, negb);
  return nega | (negb << 1);
}

/**
 * Finishes a modular reduction: -m <= a < 0 if neg = 1, and 0 <= a < 2*m if
 * neg = 0 (the top word of a may then use 32 bits). m must be odd.
 */
function zintFinishMod(
  t: Uint32Array,
  a: number,
  len: number,
  m: number,
  neg: number,
): void {
  // a (taken as nonnegative) is compared with m.
  let cc = 0;
  for (let u = 0; u < len; u++) {
    cc = (t[a + u] - t[m + u] - cc) >>> 31;
  }

  // If neg = 1, m is added. If neg = 0 and cc = 0, m is subtracted. If
  // neg = 0 and cc = 1, nothing is done: xm makes a word of m or of -m, and
  // ym makes it 0.
  const xm = -neg >>> 1;
  const ym = -(neg | (1 - cc));
  cc = neg;
  for (let u = 0; u < len; u++) {
    const mw = (t[m + u] ^ xm) & ym;
    const aw = t[a + u] - mw - cc;
    t[a + u] = aw & 0x7fffffff;
    cc = aw >>> 31;
  }
}

/**
 * Replaces a by (a*xa+b*xb)/(2^31) mod m and b by (a*ya+b*yb)/(2^31) mod m.
 * m must be odd, and m0i is -1/m[0] mod 2^31.
 */
function zintCoReduceMod(
  t: Uint32Array,
  a: number,
  b: number,
  m: number,
  len: number,
  m0i: number,
  xa: number,
  xb: number,
  ya: number,
  yb: number,
): void {
  const xal = xa >>> 0;
  const xah = Math.floor(xa / 4294967296);
  const xbl = xb >>> 0;
  const xbh = Math.floor(xb / 4294967296);
  const yal = ya >>> 0;
  const yah = Math.floor(ya / 4294967296);
  const ybl = yb >>> 0;
  const ybh = Math.floor(yb / 4294967296);

  // These are four Montgomery multiplications.
  let ccal = 0;
  let ccah = 0;
  let ccbl = 0;
  let ccbh = 0;
  const a0 = t[a];
  const b0 = t[b];
  const fa = Math.imul(Math.imul(a0, xal) + Math.imul(b0, xbl), m0i) &
    0x7fffffff;
  const fb = Math.imul(Math.imul(a0, yal) + Math.imul(b0, ybl), m0i) &
    0x7fffffff;
  for (let u = 0; u < len; u++) {
    const wa = t[a + u];
    const wb = t[b + u];
    const wm = t[m + u];
    ACC[1] = ccal;
    ACC[0] = ccah;
    accMul(wa, xal, xah);
    accMul(wb, xbl, xbh);
    accMul(wm, fa, 0);
    const zal = ACC[1];
    const zah = ACC[0] | 0;
    ACC[1] = ccbl;
    ACC[0] = ccbh;
    accMul(wa, yal, yah);
    accMul(wb, ybl, ybh);
    accMul(wm, fb, 0);
    const zbl = ACC[1];
    const zbh = ACC[0] | 0;
    if (u > 0) {
      t[a + u - 1] = zal & 0x7fffffff;
      t[b + u - 1] = zbl & 0x7fffffff;
    }
    ccal = ((zal >>> 31) | (zah << 1)) >>> 0;
    ccah = zah >> 31;
    ccbl = ((zbl >>> 31) | (zbh << 1)) >>> 0;
    ccbh = zbh >> 31;
  }
  t[a + len - 1] = ccal;
  t[b + len - 1] = ccbl;

  // -m <= a < 2*m and -m <= b < 2*m: the modulus is added or subtracted.
  zintFinishMod(t, a, len, m, ccah >>> 31);
  zintFinishMod(t, b, len, m, ccbh >>> 31);
}

/**
 * The extended binary GCD of two positive odd integers x and y, of len
 * words. The returned value is 1 if the GCD is 1, and 0 otherwise. In the
 * former case, u and v are set so that 0 <= u <= y, 0 <= v <= x and
 * x*u - y*v = 1. tmp is a work area of 4 * len words.
 *
 * Six values are maintained such that a = x*u0 - y*v0 and b = x*u1 - y*v1,
 * from a = x, u0 = 1, v0 = 0, b = y, u1 = y and v1 = x - 1. A step is:
 *
 *  - if a is even: a <- a/2, u0 <- u0/2 mod y, v0 <- v0/2 mod x;
 *  - otherwise, if b is even: the same with b, u1 and v1;
 *  - otherwise, if a > b: a <- (a-b)/2, u0 <- (u0-u1)/2 mod y,
 *    v0 <- (v0-v1)/2 mod x;
 *  - otherwise: b <- (b-a)/2, u1 <- (u1-u0)/2 mod y, v1 <- (v1-v0)/2 mod x.
 *
 * The decisions of 31 steps are taken from the two top words and the low
 * word of a and b, which gives factors pa, pb, qa and qb such that the new
 * values are (a*pa+b*pb)/2^31 and (a*qa+b*qb)/2^31. See the C code for the
 * proof.
 */
function zintBezout(
  t: Uint32Array,
  u: number,
  v: number,
  x: number,
  y: number,
  len: number,
  tmp: number,
): number {
  if (len === 0) {
    return 0;
  }

  const u0 = u;
  const v0 = v;
  const u1 = tmp;
  const v1 = u1 + len;
  const a = v1 + len;
  const b = a + len;

  const x0i = modpNinv31(t[x]);
  const y0i = modpNinv31(t[y]);

  t.copyWithin(a, x, x + len);
  t.copyWithin(b, y, y + len);
  t[u0] = 1;
  t.fill(0, u0 + 1, u0 + len);
  t.fill(0, v0, v0 + len);
  t.copyWithin(u1, y, y + len);
  t.copyWithin(v1, x, x + len);
  t[v1]--;

  // An operand has at most 31*len bits, and the total length is reduced by
  // at least 30 bits by each iteration.
  for (let num = 62 * len + 30; num >= 30; num -= 30) {
    // The top words of a and b: if j is the highest index >= 1 such that
    // a[j] != 0 or b[j] != 0, (a[j] << 31) + a[j-1] and (b[j] << 31) +
    // b[j-1]; a[0] and b[0] if there is no such index.
    let c0 = -1;
    let c1 = -1;
    let a0 = 0;
    let a1 = 0;
    let b0 = 0;
    let b1 = 0;
    for (let j = len - 1; j >= 0; j--) {
      const aw = t[a + j];
      const bw = t[b + j];
      a0 ^= (a0 ^ aw) & c0;
      a1 ^= (a1 ^ aw) & c1;
      b0 ^= (b0 ^ bw) & c0;
      b1 ^= (b1 ^ bw) & c1;
      c1 = c0;
      c0 &= (((aw | bw) + 0x7fffffff) >>> 31) - 1;
    }

    // If c1 = 0, two words were taken. Otherwise, one word was.
    a1 |= a0 & c1;
    a0 &= ~c1;
    b1 |= b0 & c1;
    b0 &= ~c1;

    // The top value of a is a0 * 2^31 + a1: two 31-bit limbs.
    let aLo = t[a] | 0;
    let bLo = t[b] | 0;

    // The factors are integers from -2^31 to 2^31, kept as doubles: a value
    // is selected by a multiplication by 0 or 1.
    let pa = 1;
    let pb = 0;
    let qa = 0;
    let qb = 1;
    for (let i = 0; i < 31; i++) {
      // In each iteration:
      //   a <- (a-b)/2 if a is odd, b is odd and a_hi > b_hi
      //   b <- (b-a)/2 if a is odd, b is odd and a_hi <= b_hi
      //   a <- a/2 if a is even
      //   b <- b/2 if a is odd and b is even
      // The low words are multiplied by 2 instead of being divided.

      // rt = 1 if a_hi > b_hi, 0 otherwise.
      const rt = (b0 - a0 - ((b1 - a1) >>> 31)) >>> 31;

      // cAB = 1 if b must be subtracted from a, cBA = 1 if a must be
      // subtracted from b, and cA = 1 if a must be divided by 2 (b is
      // otherwise).
      const oa = (aLo >>> i) & 1;
      const ob = (bLo >>> i) & 1;
      const cAB = oa & ob & rt;
      const cBA = oa & ob & (rt ^ 1);
      const cA = cAB | (oa ^ 1);
      const mAB = -cAB;
      const mBA = -cBA;
      const mA = -cA;
      const mB = cA - 1;

      // The conditional subtractions.
      aLo = (aLo - (bLo & mAB)) | 0;
      let d = a1 - (b1 & mAB);
      a0 = a0 - (b0 & mAB) - (d >>> 31);
      a1 = d & 0x7fffffff;
      pa -= qa * cAB;
      pb -= qb * cAB;
      bLo = (bLo - (aLo & mBA)) | 0;
      d = b1 - (a1 & mBA);
      b0 = b0 - (a0 & mBA) - (d >>> 31);
      b1 = d & 0x7fffffff;
      qa -= pa * cBA;
      qb -= pb * cBA;

      // The shifts.
      aLo = (aLo + (aLo & mB)) | 0;
      pa += pa * (1 - cA);
      pb += pb * (1 - cA);
      a1 ^= (a1 ^ ((a1 >>> 1) | ((a0 & 1) << 30))) & mA;
      a0 ^= (a0 ^ (a0 >>> 1)) & mA;
      bLo = (bLo + (bLo & mA)) | 0;
      qa += qa * cA;
      qb += qb * cA;
      b1 ^= (b1 ^ ((b1 >>> 1) | ((b0 & 1) << 30))) & mB;
      b0 ^= (b0 ^ (b0 >>> 1)) & mB;
    }

    // The factors are applied: pa and pb, or qa and qb, are negated if a,
    // or b, was.
    const r = zintCoReduce(t, a, b, len, pa, pb, qa, qb);
    const sa = 1 - 2 * (r & 1);
    const sb = 1 - 2 * (r >>> 1);
    pa *= sa;
    pb *= sa;
    qa *= sb;
    qb *= sb;
    zintCoReduceMod(t, u0, u1, y, len, y0i, pa, pb, qa, qb);
    zintCoReduceMod(t, v0, v1, x, len, x0i, pa, pb, qa, qb);
  }

  // a is the GCD: it must be 1, and x and y must be odd.
  let rc = t[a] ^ 1;
  for (let j = 1; j < len; j++) {
    rc |= t[a + j];
  }
  return (1 - ((rc | -rc) >>> 31)) & t[x] & t[y];
}

/**
 * Adds k*y*2^sc to x, where sc = 31 * sch + scl. The result is truncated to
 * xlen words (xlen >= ylen). x and y are signed, and k is a signed 32-bit
 * integer.
 */
function zintAddScaledMulSmall(
  t: Uint32Array,
  x: number,
  xlen: number,
  y: number,
  ylen: number,
  k: number,
  sch: number,
  scl: number,
): void {
  if (ylen === 0) {
    return;
  }

  const ysign = -(t[y + ylen - 1] >>> 30) >>> 1;
  const kl = k >>> 0;
  const kh = k >> 31;
  let tw = 0;
  let cc = 0;
  for (let u = sch; u < xlen; u++) {
    // The next word of y, scaled.
    const v = u - sch;
    const wy = v < ylen ? t[y + v] : ysign;
    const wys = ((wy << scl) & 0x7fffffff) | tw;
    tw = wy >>> (31 - scl);

    // z = wys * k + x[u] + cc, as a signed 64-bit integer.
    const s = (Math.imul(wys, kl) >>> 0) + t[x + u] + (cc >>> 0);
    const zl = s >>> 0;
    const zh = (umulh(wys, kl) + Math.imul(wys, kh) + (cc >> 31) +
      (s - zl) / 4294967296) | 0;
    t[x + u] = zl & 0x7fffffff;
    cc = (zl >>> 31) | (zh << 1);
  }
}

/**
 * Subtracts y*2^sc from x, where sc = 31 * sch + scl. The result is
 * truncated to xlen words (xlen >= ylen). x and y are signed.
 */
function zintSubScaled(
  t: Uint32Array,
  x: number,
  xlen: number,
  y: number,
  ylen: number,
  sch: number,
  scl: number,
): void {
  if (ylen === 0) {
    return;
  }

  const ysign = -(t[y + ylen - 1] >>> 30) >>> 1;
  let tw = 0;
  let cc = 0;
  for (let u = sch; u < xlen; u++) {
    const v = u - sch;
    const wy = v < ylen ? t[y + v] : ysign;
    const wys = ((wy << scl) & 0x7fffffff) | tw;
    tw = wy >>> (31 - scl);

    const w = (t[x + u] - wys - cc) | 0;
    t[x + u] = w & 0x7fffffff;
    cc = w >>> 31;
  }
}

/** Converts a one-word signed big integer into a signed value. */
function zintOneToPlain(w: number): number {
  return w | ((w & 0x40000000) << 1);
}

/**
 * Converts a polynomial to floating-point values. A coefficient has flen
 * words, and the coefficients are fstride words apart.
 */
function polyBigToFp(
  d: Float64Array,
  t: Uint32Array,
  f: number,
  flen: number,
  fstride: number,
  logn: number,
): void {
  const n = 1 << logn;
  if (flen === 0) {
    d.fill(0, 0, n);
    return;
  }
  for (let u = 0; u < n; u++, f += fstride) {
    // If the integer is negative, its absolute value is loaded, and each
    // word is negated.
    const neg = -(t[f + flen - 1] >>> 30);
    const xm = neg >>> 1;
    let cc = neg & 1;
    let x = 0;
    let fsc = 1;
    for (let v = 0; v < flen; v++, fsc *= 2147483648) {
      let w = (t[f + v] ^ xm) + cc;
      cc = w >>> 31;
      w &= 0x7fffffff;
      w = (w - ((w << 1) & neg)) | 0;
      x += w * fsc;
    }
    d[u] = x;
  }
}

/**
 * Converts a polynomial to small integers: the source values are one-word
 * integers. false is returned if the absolute value of a coefficient is
 * greater than lim.
 *
 * This is not constant-time, which is not a problem: (f, g) is discarded
 * on a failure.
 */
function polyBigToSmall(
  d: Int8Array,
  t: Uint32Array,
  s: number,
  lim: number,
  logn: number,
): boolean {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    const z = zintOneToPlain(t[s + u]);
    if (z < -lim || z > lim) {
      return false;
    }
    d[u] = z;
  }
  return true;
}

/**
 * Subtracts k*f from F, where F, f and k are polynomials modulo X^N+1. The
 * coefficients of k are signed 32-bit integers, scaled by 2^sc, where
 * sc = 31 * sch + scl.
 *
 * This is the quadratic algorithm.
 */
function polySubScaled(
  t: Uint32Array,
  F: number,
  Flen: number,
  Fstride: number,
  f: number,
  flen: number,
  fstride: number,
  k: Int32Array,
  sch: number,
  scl: number,
  logn: number,
): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    let kf = -k[u] | 0;
    let x = F + u * Fstride;
    let y = f;
    for (let v = 0; v < n; v++) {
      zintAddScaledMulSmall(t, x, Flen, y, flen, kf, sch, scl);
      if (u + v === n - 1) {
        x = F;
        kf = -kf | 0;
      } else {
        x += Fstride;
      }
      y += fstride;
    }
  }
}

/**
 * Subtracts k*f from F, with the NTT: for a large degree and relatively
 * small integers. tmp is a work area.
 */
function polySubScaledNtt(
  t: Uint32Array,
  F: number,
  Flen: number,
  Fstride: number,
  f: number,
  flen: number,
  fstride: number,
  k: Int32Array,
  sch: number,
  scl: number,
  logn: number,
  tmp: number,
): void {
  const n = 1 << logn;
  const tlen = flen + 1;
  const gm = tmp;
  const igm = gm + n;
  const fk = igm + n;
  const t1 = fk + n * tlen;

  // k*f in fk, in the RNS representation.
  for (let u = 0; u < tlen; u++) {
    const p = PRIMES[3 * u];
    const p0i = modpNinv31(p);
    const R2 = modpR2(p, p0i);
    const Rx = modpRx(flen, p, p0i, R2);
    modpMkgm2(t, gm, igm, logn, PRIMES[3 * u + 1], p, p0i);

    for (let v = 0; v < n; v++) {
      t[t1 + v] = modpSet(k[v], p);
    }
    modpNTT2(t, t1, 1, gm, logn, p, p0i);
    for (let v = 0, y = f, x = fk + u; v < n; v++, y += fstride, x += tlen) {
      t[x] = zintModSmallSigned(t, y, flen, p, p0i, R2, Rx);
    }
    modpNTT2(t, fk + u, tlen, gm, logn, p, p0i);
    for (let v = 0, x = fk + u; v < n; v++, x += tlen) {
      t[x] = modpMontymul(
        modpMontymul(t[t1 + v], t[x], p, p0i),
        R2,
        p,
        p0i,
      );
    }
    modpINTT2(t, fk + u, tlen, igm, logn, p, p0i);
  }

  // k*f is rebuilt, and it is subtracted, scaled, from F.
  zintRebuildCRT(t, fk, tlen, tlen, n, true, t1);
  for (let u = 0, x = F, y = fk; u < n; u++, x += Fstride, y += tlen) {
    zintSubScaled(t, x, Flen, y, tlen, sch, scl);
  }
}

/*
 * The Gaussian sampler of f and g.
 */

/**
 * The discrete Gaussian distribution D(x) = exp(-(x^2)/(2*sigma^2)), where
 * sigma = 1.17*sqrt(q/(2*N)), q = 12289 and N = 1024. The element 0 is
 * P(x = 0), and the element k > 0 is P(x >= k+1 | x > 0). The probabilities
 * are scaled up by 2^63: these are the high words and the low words.
 */
// deno-fmt-ignore
const GAUSS_1024_12289_HI = new Uint32Array([
  0x11d137d8, 0x590c40f6, 0x3898e41d, 0x20a964ef, 0x1107d1ae, 0x07fe1ec2,
  0x035dafca, 0x0144d983, 0x006d6bee, 0x0020e1a0, 0x0008cddd, 0x0002192f,
  0x000071df, 0x00001574, 0x00000397, 0x00000088, 0x00000012, 0x00000002,
  0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
  0x00000000, 0x00000000, 0x00000000,
]);
// deno-fmt-ignore
const GAUSS_1024_12289_LO = new Uint32Array([
  0x2df2ab58, 0x3ff5f974, 0x85b975b7, 0x50858ff9, 0x973857eb, 0x9220ea37,
  0xcd37a439, 0x06216d42, 0xeaf81655, 0x0d6fa84c, 0xcd9dda9c, 0xc3dcdcb4,
  0xcd3c57e9, 0x938d76eb, 0x4b0c33e5, 0x9d3da6fe, 0x04ddc6cb, 0x1bd3b27a,
  0x38091f5e, 0x05287db0, 0x006bc528, 0x0007cbfb, 0x00007ffc, 0x00000746,
  0x0000005e, 0x00000004, 0x00000000,
]);

/**
 * Generates a random value with a Gaussian distribution centered on 0, of
 * standard deviation 1.17*sqrt(q/(2*N)). The table is for N = 1024: as the
 * sum of two independent values of standard deviation sigma has the
 * standard deviation sigma*sqrt(2), more values are added for a lower
 * degree. buf is a work area of 8 octets.
 */
function mkgauss(rng: Keccak, logn: number, buf: Uint8Array): number {
  const g = 1 << (10 - logn);
  let val = 0;
  for (let u = 0; u < g; u++) {
    // Two random 64-bit values, in the little-endian order, are used. The
    // first one decides whether the value is 0 (the flag f), and its sign
    // (the flag neg). The second one gives a non-zero value. The table is
    // read completely.
    rng.writeIntoUnsafe(buf);
    let rl = (buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24)) >>> 0;
    let rh = (buf[4] | (buf[5] << 8) | (buf[6] << 16) | (buf[7] << 24)) >>> 0;
    const neg = rh >>> 31;
    rh &= 0x7fffffff;

    // f = 1 if r < table[0]: the borrow of the 64-bit subtraction.
    let gl = GAUSS_1024_12289_LO[0];
    let bw = ((~rl & gl) | ((~rl | gl) & (rl - gl))) >>> 31;
    let f = (rh - GAUSS_1024_12289_HI[0] - bw) >>> 31;

    // v is the index of the first element which is not greater than r,
    // unless f was already 1.
    let v = 0;
    rng.writeIntoUnsafe(buf);
    rl = (buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24)) >>> 0;
    rh = (buf[4] | (buf[5] << 8) | (buf[6] << 16) | (buf[7] << 24)) &
      0x7fffffff;
    for (let k = 1; k < GAUSS_1024_12289_HI.length; k++) {
      gl = GAUSS_1024_12289_LO[k];
      bw = ((~rl & gl) | ((~rl | gl) & (rl - gl))) >>> 31;
      const t = ((rh - GAUSS_1024_12289_HI[k] - bw) >>> 31) ^ 1;
      v |= k & -(t & (f ^ 1));
      f |= t;
    }

    // The sign is applied: it has no effect on 0.
    val += (v ^ -neg) + neg;
  }
  return val;
}

/**
 * Generates a random polynomial with a Gaussian distribution, such that its
 * resultant with X^N+1 is odd.
 */
function polySmallMkgauss(
  rng: Keccak,
  f: Int8Array,
  logn: number,
  buf: Uint8Array,
): void {
  const n = 1 << logn;
  let mod2 = 0;
  for (let u = 0; u < n; u++) {
    for (;;) {
      const s = mkgauss(rng, logn, buf);

      // The coefficient must fit in -127..+127, which is always the case
      // except for the very low degrees.
      if (s < -127 || s > 127) {
        continue;
      }

      // The sum of the coefficients must be odd. Otherwise, the resultant
      // of the polynomial with X^N+1 is even, and the binary GCD fails.
      if (u === n - 1) {
        if ((mod2 ^ (s & 1)) === 0) {
          continue;
        }
      } else {
        mod2 ^= s & 1;
      }
      f[u] = s;
      break;
    }
  }
}

/*
 * The NTRU equation.
 */

/**
 * The lengths, in 31-bit words, of the intermediate values:
 * MAX_BL_SMALL[depth] for f and g at that depth, and MAX_BL_LARGE[depth]
 * for the unreduced F and G at that depth.
 */
const MAX_BL_SMALL = [1, 1, 2, 2, 4, 7, 14, 27, 53, 106, 209];
const MAX_BL_LARGE = [2, 2, 5, 7, 12, 21, 40, 78, 157, 308];

/**
 * The average and the standard deviation of the maximum size, in bits, of
 * the coefficients of (f, g), by depth: they give the bounds for the Babai
 * reduction.
 */
const BITLENGTH_AVG = [4, 11, 24, 50, 102, 202, 401, 794, 1577, 3138, 6308];
const BITLENGTH_STD = [0, 1, 1, 1, 1, 2, 4, 5, 8, 13, 25];

/**
 * The minimal depth at which the intermediate values are rebuilt in the
 * reconstruction of f and g.
 */
const DEPTH_INT_FG = 4;

/** 1.5 * 2^52. */
const RINT_MAGIC = 6755399441055744;

/**
 * Rounds to the nearest integer, a tie to the even one (fpr_rint).
 *
 * For |x| < 2^51, x + 1.5 * 2^52 is between 2^52 and 2^53, where the doubles
 * are the integers: the addition does the rounding. The values of the key
 * generation are far below that bound; the other branch is for completeness.
 */
function rint(x: number): number {
  if (Math.abs(x) < 2251799813685248) {
    return (x + RINT_MAGIC) - RINT_MAGIC;
  }
  const r = Math.floor(x);
  const d = x - r;
  if (d < 0.5) {
    return r;
  }
  return d > 0.5 || r % 2 !== 0 ? r + 1 : r;
}

/**
 * The squared norm of a short vector: 2^32-1 if it is not lower than 2^31.
 */
function polySmallSqnorm(f: Int8Array, logn: number): number {
  const n = 1 << logn;
  let s = 0;
  let ng = 0;
  for (let u = 0; u < n; u++) {
    const z = f[u];
    s = (s + z * z) | 0;
    ng |= s;
  }
  return (s | -(ng >>> 31)) >>> 0;
}

/** Converts a small vector to floating point. */
function polySmallToFp(x: Float64Array, f: Int8Array, logn: number): void {
  const n = 1 << logn;
  for (let u = 0; u < n; u++) {
    x[u] = f[u];
  }
}

/**
 * From f and g of the degree N = 2^logn, with the length of the depth
 * `depth`, computes f' and g' of the degree N/2, with the length of the
 * depth `depth + 1`. The values are in the RNS representation; the input
 * and the output may also be in the NTT representation.
 */
function makeFgStep(
  t: Uint32Array,
  data: number,
  logn: number,
  depth: number,
  inNtt: boolean,
  outNtt: boolean,
): void {
  const n = 1 << logn;
  const hn = n >> 1;
  const slen = MAX_BL_SMALL[depth];
  const tlen = MAX_BL_SMALL[depth + 1];

  // Room is made for the result.
  const fd = data;
  const gd = fd + hn * tlen;
  const fs = gd + hn * tlen;
  const gs = fs + n * slen;
  const gm = gs + n * slen;
  const igm = gm + n;
  const t1 = igm + n;
  t.copyWithin(fs, data, data + 2 * n * slen);

  // The first slen words: the input values are used, and the inverse NTT
  // is applied to them.
  for (let u = 0; u < slen; u++) {
    const p = PRIMES[3 * u];
    const p0i = modpNinv31(p);
    const R2 = modpR2(p, p0i);
    modpMkgm2(t, gm, igm, logn, PRIMES[3 * u + 1], p, p0i);

    for (let v = 0, x = fs + u; v < n; v++, x += slen) {
      t[t1 + v] = t[x];
    }
    if (!inNtt) {
      modpNTT2(t, t1, 1, gm, logn, p, p0i);
    }
    for (let v = 0, x = fd + u; v < hn; v++, x += tlen) {
      const w0 = t[t1 + (v << 1)];
      const w1 = t[t1 + (v << 1) + 1];
      t[x] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i);
    }
    if (inNtt) {
      modpINTT2(t, fs + u, slen, igm, logn, p, p0i);
    }

    for (let v = 0, x = gs + u; v < n; v++, x += slen) {
      t[t1 + v] = t[x];
    }
    if (!inNtt) {
      modpNTT2(t, t1, 1, gm, logn, p, p0i);
    }
    for (let v = 0, x = gd + u; v < hn; v++, x += tlen) {
      const w0 = t[t1 + (v << 1)];
      const w1 = t[t1 + (v << 1) + 1];
      t[x] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i);
    }
    if (inNtt) {
      modpINTT2(t, gs + u, slen, igm, logn, p, p0i);
    }

    if (!outNtt) {
      modpINTT2(t, fd + u, tlen, igm, logn - 1, p, p0i);
      modpINTT2(t, gd + u, tlen, igm, logn - 1, p, p0i);
    }
  }

  // The words of fs and gs are not in the NTT representation any more: the
  // values are rebuilt.
  zintRebuildCRT(t, fs, slen, slen, n, true, gm);
  zintRebuildCRT(t, gs, slen, slen, n, true, gm);

  // The remaining words: the values are reduced modulo the primes.
  for (let u = slen; u < tlen; u++) {
    const p = PRIMES[3 * u];
    const p0i = modpNinv31(p);
    const R2 = modpR2(p, p0i);
    const Rx = modpRx(slen, p, p0i, R2);
    modpMkgm2(t, gm, igm, logn, PRIMES[3 * u + 1], p, p0i);
    for (let v = 0, x = fs; v < n; v++, x += slen) {
      t[t1 + v] = zintModSmallSigned(t, x, slen, p, p0i, R2, Rx);
    }
    modpNTT2(t, t1, 1, gm, logn, p, p0i);
    for (let v = 0, x = fd + u; v < hn; v++, x += tlen) {
      const w0 = t[t1 + (v << 1)];
      const w1 = t[t1 + (v << 1) + 1];
      t[x] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i);
    }
    for (let v = 0, x = gs; v < n; v++, x += slen) {
      t[t1 + v] = zintModSmallSigned(t, x, slen, p, p0i, R2, Rx);
    }
    modpNTT2(t, t1, 1, gm, logn, p, p0i);
    for (let v = 0, x = gd + u; v < hn; v++, x += tlen) {
      const w0 = t[t1 + (v << 1)];
      const w1 = t[t1 + (v << 1) + 1];
      t[x] = modpMontymul(modpMontymul(w0, w1, p, p0i), R2, p, p0i);
    }

    if (!outNtt) {
      modpINTT2(t, fd + u, tlen, igm, logn - 1, p, p0i);
      modpINTT2(t, gd + u, tlen, igm, logn - 1, p, p0i);
    }
  }
}

/**
 * Computes f and g at a depth (0 <= depth <= logn), in the RNS
 * representation, from data: MAX_BL_SMALL[depth] words per integer.
 */
function makeFg(
  t: Uint32Array,
  data: number,
  f: Int8Array,
  g: Int8Array,
  logn: number,
  depth: number,
  outNtt: boolean,
): void {
  const n = 1 << logn;
  const ft = data;
  const gt = ft + n;
  const p0 = PRIMES[0];
  for (let u = 0; u < n; u++) {
    t[ft + u] = modpSet(f[u], p0);
    t[gt + u] = modpSet(g[u], p0);
  }

  if (depth === 0 && outNtt) {
    const p0i = modpNinv31(p0);
    const gm = gt + n;
    const igm = gm + n;
    modpMkgm2(t, gm, igm, logn, PRIMES[1], p0, p0i);
    modpNTT2(t, ft, 1, gm, logn, p0, p0i);
    modpNTT2(t, gt, 1, gm, logn, p0, p0i);
    return;
  }

  for (let d = 0; d < depth; d++) {
    makeFgStep(t, data, logn - d, d, d !== 0, (d + 1) < depth || outNtt);
  }
}

/**
 * The deepest level: the resultants of f and g with X^N+1 are computed,
 * and the binary GCD gives F and G, at the start of the work area.
 */
function solveNTRUDeepest(
  lognTop: number,
  f: Int8Array,
  g: Int8Array,
  t: Uint32Array,
): boolean {
  const len = MAX_BL_SMALL[lognTop];

  const Fp = 0;
  const Gp = Fp + len;
  const fp = Gp + len;
  const gp = fp + len;
  const t1 = gp + len;

  makeFg(t, fp, f, g, lognTop, lognTop, false);

  // The two resultants are rebuilt: they are nonnegative.
  zintRebuildCRT(t, fp, len, len, 2, false, t1);

  // The binary GCD needs both of them to be odd. A failure is not secret:
  // (f, g) is discarded.
  if (zintBezout(t, Gp, Fp, fp, gp, len, t1) === 0) {
    return false;
  }

  // The two values are multiplied by q: they must fit.
  const q = 12289;
  if (zintMulSmall(t, Fp, len, q) !== 0 || zintMulSmall(t, Gp, len, q) !== 0) {
    return false;
  }
  return true;
}

/**
 * An intermediate level: F and G of the deeper level are at the start of
 * the work area, and they are replaced by F and G of this level.
 */
function solveNTRUIntermediate(
  lognTop: number,
  f: Int8Array,
  g: Int8Array,
  depth: number,
  t: Uint32Array,
): boolean {
  // F and G of the deeper level have the degree N/2, where N = 2^logn.
  const logn = lognTop - depth;
  const n = 1 << logn;
  const hn = n >> 1;

  // slen: the length of f and g, and of the reduced F and G which are
  //       returned (degree N).
  // dlen: the length of F and G of the deeper level (degree N/2).
  // llen: the length of the unreduced F and G (degree N).
  const slen = MAX_BL_SMALL[depth];
  const dlen = MAX_BL_SMALL[depth + 1];
  const llen = MAX_BL_LARGE[depth];

  // Fd and Gd are F and G of the deeper level. f and g of this level are
  // computed after them, in the RNS and NTT representation.
  let Fd = 0;
  let Gd = Fd + dlen * hn;
  let ft = Gd + dlen * hn;
  makeFg(t, ft, f, g, lognTop, depth, true);

  // f and g are moved to make room for the unreduced F and G, and Fd and
  // Gd are moved after them.
  const Ft = 0;
  const Gt = Ft + n * llen;
  let t1 = Gt + n * llen;
  t.copyWithin(t1, ft, ft + 2 * n * slen);
  ft = t1;
  const gt = ft + slen * n;
  t1 = gt + slen * n;
  t.copyWithin(t1, Fd, Fd + 2 * hn * dlen);
  Fd = t1;
  Gd = Fd + hn * dlen;

  // Fd and Gd are reduced modulo the small primes, into Ft and Gt (only n/2
  // values in each).
  for (let u = 0; u < llen; u++) {
    const p = PRIMES[3 * u];
    const p0i = modpNinv31(p);
    const R2 = modpR2(p, p0i);
    const Rx = modpRx(dlen, p, p0i, R2);
    for (
      let v = 0, xs = Fd, ys = Gd, xd = Ft + u, yd = Gt + u;
      v < hn;
      v++, xs += dlen, ys += dlen, xd += llen, yd += llen
    ) {
      t[xd] = zintModSmallSigned(t, xs, dlen, p, p0i, R2, Rx);
      t[yd] = zintModSmallSigned(t, ys, dlen, p, p0i, R2, Rx);
    }
  }

  // F and G modulo the small primes. Fd and Gd are not used any more.
  for (let u = 0; u < llen; u++) {
    const p = PRIMES[3 * u];
    const p0i = modpNinv31(p);
    const R2 = modpR2(p, p0i);

    // After slen words, f and g are not in the NTT representation any more:
    // they are rebuilt.
    if (u === slen) {
      zintRebuildCRT(t, ft, slen, slen, n, true, t1);
      zintRebuildCRT(t, gt, slen, slen, n, true, t1);
    }

    const gm = t1;
    const igm = gm + n;
    const fx = igm + n;
    const gx = fx + n;

    modpMkgm2(t, gm, igm, logn, PRIMES[3 * u + 1], p, p0i);

    if (u < slen) {
      for (
        let v = 0, x = ft + u, y = gt + u;
        v < n;
        v++, x += slen, y += slen
      ) {
        t[fx + v] = t[x];
        t[gx + v] = t[y];
      }
      modpINTT2(t, ft + u, slen, igm, logn, p, p0i);
      modpINTT2(t, gt + u, slen, igm, logn, p, p0i);
    } else {
      const Rx = modpRx(slen, p, p0i, R2);
      for (let v = 0, x = ft, y = gt; v < n; v++, x += slen, y += slen) {
        t[fx + v] = zintModSmallSigned(t, x, slen, p, p0i, R2, Rx);
        t[gx + v] = zintModSmallSigned(t, y, slen, p, p0i, R2, Rx);
      }
      modpNTT2(t, fx, 1, gm, logn, p, p0i);
      modpNTT2(t, gx, 1, gm, logn, p, p0i);
    }

    // F' and G' modulo p, in the NTT representation (degree n/2): they
    // were stored in Ft and Gt.
    const Fp = gx + n;
    const Gp = Fp + hn;
    for (let v = 0, x = Ft + u, y = Gt + u; v < hn; v++, x += llen, y += llen) {
      t[Fp + v] = t[x];
      t[Gp + v] = t[y];
    }
    modpNTT2(t, Fp, 1, gm, logn - 1, p, p0i);
    modpNTT2(t, Gp, 1, gm, logn - 1, p, p0i);

    // F and G modulo p:
    //   f'(x^2) = N(f)(x^2) = f * adj(f)
    //   g'(x^2) = N(g)(x^2) = g * adj(g)
    //   f'*G' - g'*F' = q
    //   F = F'(x^2) * adj(g)
    //   G = G'(x^2) * adj(f)
    // In the NTT representation, the two roots x and -x, which share x^2,
    // are consecutive, and adj(f)(x) = f(-x).
    for (
      let v = 0, x = Ft + u, y = Gt + u;
      v < hn;
      v++, x += llen << 1, y += llen << 1
    ) {
      const ftA = t[fx + (v << 1)];
      const ftB = t[fx + (v << 1) + 1];
      const gtA = t[gx + (v << 1)];
      const gtB = t[gx + (v << 1) + 1];
      const mFp = modpMontymul(t[Fp + v], R2, p, p0i);
      const mGp = modpMontymul(t[Gp + v], R2, p, p0i);
      t[x] = modpMontymul(gtB, mFp, p, p0i);
      t[x + llen] = modpMontymul(gtA, mFp, p, p0i);
      t[y] = modpMontymul(ftB, mGp, p, p0i);
      t[y + llen] = modpMontymul(ftA, mGp, p, p0i);
    }
    modpINTT2(t, Ft + u, llen, igm, logn, p, p0i);
    modpINTT2(t, Gt + u, llen, igm, logn, p, p0i);
  }

  // F and G are rebuilt. Ft, Gt, ft and gt are then consecutive.
  zintRebuildCRT(t, Ft, llen, llen, n, true, t1);
  zintRebuildCRT(t, Gt, llen, llen, n, true, t1);

  // The Babai reduction brings F and G back to slen words.
  //
  // The top bits of the coefficients of f and g are converted to floating
  // point, and adj(f), adj(g) and 1/(f*adj(f)+g*adj(g)) are computed with
  // the FFT. Then, repeatedly:
  //
  //  - the top bits of the coefficients of F and G are converted to
  //    floating point, to compute
  //    (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g));
  //
  //  - that value is rounded to a polynomial k with integer coefficients,
  //    which are scaled to fit in 32 bits;
  //
  //  - k*f is subtracted from F, and k*g from G.
  //
  // The length of F and G is not measured (it is secret): a maximum size
  // is assumed in each iteration, with a reduction of at least 25 bits
  // per iteration.
  const rt1 = new Float64Array(n);
  const rt2 = new Float64Array(n);
  const rt3 = new Float64Array(n);
  const rt4 = new Float64Array(n);
  const rt5 = new Float64Array(n >> 1);
  const k = new Int32Array(n);

  // f and g in rt3 and rt4: only the top 10 words are taken, so that the
  // values are below 2^310 or so. They are scaled down by 2^scaleFg.
  let rlen = slen > 10 ? 10 : slen;
  polyBigToFp(rt3, t, ft + slen - rlen, rlen, slen, logn);
  polyBigToFp(rt4, t, gt + slen - rlen, rlen, slen, logn);
  const scaleFg = 31 * (slen - rlen);

  // The bounds for the maximum size (in bits) of the coefficients of
  // (f, g): the average, give or take six standard deviations.
  const minblFg = BITLENGTH_AVG[depth] - 6 * BITLENGTH_STD[depth];
  const maxblFg = BITLENGTH_AVG[depth] + 6 * BITLENGTH_STD[depth];

  // 1/(f*adj(f)+g*adj(g)) in rt5, adj(f) in rt3 and adj(g) in rt4.
  FFT(rt3, logn);
  FFT(rt4, logn);
  polyInvnorm2Fft(rt5, rt3, rt4, logn);
  polyAdjFft(rt3, logn);
  polyAdjFft(rt4, logn);

  // maxblFG is the expected maximum bit length of the coefficients of F and
  // G, and FGlen the corresponding word length.
  let FGlen = llen;
  let maxblFG = 31 * llen;

  // The size of the coefficients of k is about the difference of the sizes
  // of (F, G) and (f, g): the scaling of k starts at maxblFG - minblFg, and
  // it goes down to zero.
  let scaleK = maxblFG - minblFg;

  for (;;) {
    // F and G in floating point, scaled if they have more than 10 words.
    rlen = FGlen > 10 ? 10 : FGlen;
    const scaleFG = 31 * (FGlen - rlen);
    polyBigToFp(rt1, t, Ft + FGlen - rlen, rlen, llen, logn);
    polyBigToFp(rt2, t, Gt + FGlen - rlen, rlen, llen, logn);

    // (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g)) in rt2.
    FFT(rt1, logn);
    FFT(rt2, logn);
    polyMulFft(rt1, rt3, logn);
    polyMulFft(rt2, rt4, logn);
    polyAdd(rt2, rt1, logn);
    polyMulAutoadjFft(rt2, rt5, logn);
    iFFT(rt2, logn);

    // The value in rt2 is scaled by scaleFG - scaleFg, and it must be
    // scaled by scaleK: it is multiplied by 2^(-dc). dc is not secret.
    let dc = scaleK - scaleFG + scaleFg;
    let pt: number;
    if (dc < 0) {
      dc = -dc;
      pt = 2;
    } else {
      pt = 0.5;
    }
    let pdc = 1;
    while (dc !== 0) {
      if ((dc & 1) !== 0) {
        pdc *= pt;
      }
      dc >>= 1;
      pt *= pt;
    }

    for (let u = 0; u < n; u++) {
      const xv = rt2[u] * pdc;

      // A value is out of the bounds only if the algorithm fails: the
      // test is not secret, as (f, g) is then discarded.
      if (!(-2147483647 < xv) || !(xv < 2147483647)) {
        return false;
      }
      k[u] = rint(xv);
    }

    // k*f and k*g are computed with the NTT at a low depth.
    const sch = (scaleK / 31) | 0;
    const scl = scaleK % 31;
    if (depth <= DEPTH_INT_FG) {
      polySubScaledNtt(
        t,
        Ft,
        FGlen,
        llen,
        ft,
        slen,
        slen,
        k,
        sch,
        scl,
        logn,
        t1,
      );
      polySubScaledNtt(
        t,
        Gt,
        FGlen,
        llen,
        gt,
        slen,
        slen,
        k,
        sch,
        scl,
        logn,
        t1,
      );
    } else {
      polySubScaled(t, Ft, FGlen, llen, ft, slen, slen, k, sch, scl, logn);
      polySubScaled(t, Gt, FGlen, llen, gt, slen, slen, k, sch, scl, logn);
    }

    // The new maximum size of (F, G), if (f, g) has the maximal length.
    const newMaxblFG = scaleK + maxblFg + 10;
    if (newMaxblFG < maxblFG) {
      maxblFG = newMaxblFG;
      if (FGlen * 31 >= maxblFG + 31) {
        FGlen--;
      }
    }

    // The loop ends when it was done with an unscaled k.
    if (scaleK <= 0) {
      break;
    }
    scaleK -= 25;
    if (scaleK < 0) {
      scaleK = 0;
    }
  }

  // If the length of (F, G) is below slen, the sign is extended.
  if (FGlen < slen) {
    for (let u = 0, x = Ft, y = Gt; u < n; u++, x += llen, y += llen) {
      let sw = -(t[x + FGlen - 1] >>> 30) >>> 1;
      for (let v = FGlen; v < slen; v++) {
        t[x + v] = sw;
      }
      sw = -(t[y + FGlen - 1] >>> 30) >>> 1;
      for (let v = FGlen; v < slen; v++) {
        t[y + v] = sw;
      }
    }
  }

  // The values are compressed to slen words.
  for (let u = 0, x = 0, y = 0; u < (n << 1); u++, x += slen, y += llen) {
    t.copyWithin(x, y, y + slen);
  }
  return true;
}

/**
 * The level of the depth 1: F and G of the deeper level are at the start of
 * the work area, and they are replaced by F and G of this level.
 *
 * The reconstruction of the unreduced F and G is the one of
 * solveNTRUIntermediate(). They fit in 53 bits, which makes the Babai
 * reduction much simpler.
 */
function solveNTRUBinaryDepth1(
  lognTop: number,
  f: Int8Array,
  g: Int8Array,
  t: Uint32Array,
): boolean {
  const depth = 1;
  const nTop = 1 << lognTop;
  const logn = lognTop - depth;
  const n = 1 << logn;
  const hn = n >> 1;

  const slen = MAX_BL_SMALL[depth];
  const dlen = MAX_BL_SMALL[depth + 1];
  const llen = MAX_BL_LARGE[depth];

  // Fd and Gd are F and G of the deeper level, and Ft and Gt the unreduced
  // F and G.
  const Fd = 0;
  const Gd = Fd + dlen * hn;
  let Ft = Gd + dlen * hn;
  let Gt = Ft + llen * n;

  // Fd and Gd are reduced modulo the small primes, into Ft and Gt.
  for (let u = 0; u < llen; u++) {
    const p = PRIMES[3 * u];
    const p0i = modpNinv31(p);
    const R2 = modpR2(p, p0i);
    const Rx = modpRx(dlen, p, p0i, R2);
    for (
      let v = 0, xs = Fd, ys = Gd, xd = Ft + u, yd = Gt + u;
      v < hn;
      v++, xs += dlen, ys += dlen, xd += llen, yd += llen
    ) {
      t[xd] = zintModSmallSigned(t, xs, dlen, p, p0i, R2, Rx);
      t[yd] = zintModSmallSigned(t, ys, dlen, p, p0i, R2, Rx);
    }
  }

  // Fd and Gd are squeezed out.
  t.copyWithin(0, Ft, Ft + llen * n);
  Ft = 0;
  t.copyWithin(Ft + llen * n, Gt, Gt + llen * n);
  Gt = Ft + llen * n;
  const ft = Gt + llen * n;
  const gt = ft + slen * n;
  const t1 = gt + slen * n;

  // F and G modulo the small primes.
  for (let u = 0; u < llen; u++) {
    const p = PRIMES[3 * u];
    const p0i = modpNinv31(p);
    const R2 = modpR2(p, p0i);

    // f and g of this level are computed from the ones of the full degree.
    // modpMkgm2() fills nTop elements of igm, of which n are used: fx
    // overlaps the other ones, and it is set after that.
    const gm = t1;
    let igm = gm + nTop;
    let fx = igm + n;
    let gx = fx + nTop;
    modpMkgm2(t, gm, igm, lognTop, PRIMES[3 * u + 1], p, p0i);

    for (let v = 0; v < nTop; v++) {
      t[fx + v] = modpSet(f[v], p);
      t[gx + v] = modpSet(g[v], p);
    }

    modpNTT2(t, fx, 1, gm, lognTop, p, p0i);
    modpNTT2(t, gx, 1, gm, lognTop, p, p0i);
    for (let e = lognTop; e > logn; e--) {
      modpPolyRecRes(t, fx, e, p, p0i, R2);
      modpPolyRecRes(t, gx, e, p, p0i, R2);
    }

    // Only the tables for the degree n are used from now on.
    t.copyWithin(gm + n, igm, igm + n);
    igm = gm + n;
    t.copyWithin(igm + n, fx, fx + n);
    fx = igm + n;
    t.copyWithin(fx + n, gx, gx + n);
    gx = fx + n;

    // F' and G' modulo p, in the NTT representation (degree n/2): they
    // were stored in Ft and Gt.
    const Fp = gx + n;
    const Gp = Fp + hn;
    for (let v = 0, x = Ft + u, y = Gt + u; v < hn; v++, x += llen, y += llen) {
      t[Fp + v] = t[x];
      t[Gp + v] = t[y];
    }
    modpNTT2(t, Fp, 1, gm, logn - 1, p, p0i);
    modpNTT2(t, Gp, 1, gm, logn - 1, p, p0i);

    // F = F'(x^2) * adj(g) and G = G'(x^2) * adj(f) modulo p: see
    // solveNTRUIntermediate().
    for (
      let v = 0, x = Ft + u, y = Gt + u;
      v < hn;
      v++, x += llen << 1, y += llen << 1
    ) {
      const ftA = t[fx + (v << 1)];
      const ftB = t[fx + (v << 1) + 1];
      const gtA = t[gx + (v << 1)];
      const gtB = t[gx + (v << 1) + 1];
      const mFp = modpMontymul(t[Fp + v], R2, p, p0i);
      const mGp = modpMontymul(t[Gp + v], R2, p, p0i);
      t[x] = modpMontymul(gtB, mFp, p, p0i);
      t[x + llen] = modpMontymul(gtA, mFp, p, p0i);
      t[y] = modpMontymul(ftB, mGp, p, p0i);
      t[y + llen] = modpMontymul(ftA, mGp, p, p0i);
    }
    modpINTT2(t, Ft + u, llen, igm, logn, p, p0i);
    modpINTT2(t, Gt + u, llen, igm, logn, p, p0i);

    // ft and gt are also saved (only slen words).
    if (u < slen) {
      modpINTT2(t, fx, 1, igm, logn, p, p0i);
      modpINTT2(t, gx, 1, igm, logn, p, p0i);
      for (
        let v = 0, x = ft + u, y = gt + u;
        v < n;
        v++, x += slen, y += slen
      ) {
        t[x] = t[fx + v];
        t[y] = t[gx + v];
      }
    }
  }

  // f, g, F and G are rebuilt: the elements of F and G are consecutive, and
  // so are the ones of f and g.
  zintRebuildCRT(t, Ft, llen, llen, n << 1, true, t1);
  zintRebuildCRT(t, ft, slen, slen, n << 1, true, t1);

  // The Babai reduction: F, G, f and g are converted to floating point,
  // without a scaling, and one pass is enough.
  const rt1 = new Float64Array(n);
  const rt2 = new Float64Array(n);
  const rt3 = new Float64Array(n);
  const rt4 = new Float64Array(n);
  const rt5 = new Float64Array(n);
  const rt6 = new Float64Array(n >> 1);
  polyBigToFp(rt1, t, Ft, llen, llen, logn);
  polyBigToFp(rt2, t, Gt, llen, llen, logn);
  polyBigToFp(rt3, t, ft, slen, slen, logn);
  polyBigToFp(rt4, t, gt, slen, slen, logn);

  FFT(rt1, logn);
  FFT(rt2, logn);
  FFT(rt3, logn);
  FFT(rt4, logn);

  // rt5 = F*adj(f) + G*adj(g) and rt6 = 1 / (f*adj(f) + g*adj(g)), then
  // rt5 = (F*adj(f)+G*adj(g)) / (f*adj(f)+g*adj(g)).
  polyAddMuladjFft(rt5, rt1, rt2, rt3, rt4, logn);
  polyInvnorm2Fft(rt6, rt3, rt4, logn);
  polyMulAutoadjFft(rt5, rt6, logn);

  // k is rt5, rounded. A value which is not below 2^63 is a failure:
  // (f, g) is then discarded, and the test is not secret.
  iFFT(rt5, logn);
  for (let u = 0; u < n; u++) {
    const z = rt5[u];
    if (!(z < 9223372036854775808) || !(-9223372036854775808 < z)) {
      return false;
    }
    rt5[u] = rint(z);
  }
  FFT(rt5, logn);

  // k*f is subtracted from F, and k*g from G.
  polyMulFft(rt3, rt5, logn);
  polyMulFft(rt4, rt5, logn);
  polySub(rt1, rt3, logn);
  polySub(rt2, rt4, logn);
  iFFT(rt1, logn);
  iFFT(rt2, logn);

  // F and G are converted back to integers: one word (32 bits, two's
  // complement) per coefficient.
  for (let u = 0; u < n; u++) {
    t[u] = rint(rt1[u]);
    t[n + u] = rint(rt2[u]);
  }
  return true;
}

/**
 * The top level: F and G of the deeper level are at the start of the work
 * area, and they are replaced by F and G.
 *
 * Everything fits in 31 bits: only the first small prime is used.
 */
function solveNTRUBinaryDepth0(
  logn: number,
  f: Int8Array,
  g: Int8Array,
  t: Uint32Array,
): boolean {
  const n = 1 << logn;
  const hn = n >> 1;

  const p = PRIMES[0];
  const p0i = modpNinv31(p);
  const R2 = modpR2(p, p0i);

  const Fp = 0;
  let Gp = Fp + hn;
  const ft = Gp + hn;
  const gt = ft + n;
  const gm = gt + n;
  const igm = gm + n;

  modpMkgm2(t, gm, igm, logn, PRIMES[1], p, p0i);

  // F' and G' in the NTT representation.
  for (let u = 0; u < hn; u++) {
    t[Fp + u] = modpSet(zintOneToPlain(t[Fp + u]), p);
    t[Gp + u] = modpSet(zintOneToPlain(t[Gp + u]), p);
  }
  modpNTT2(t, Fp, 1, gm, logn - 1, p, p0i);
  modpNTT2(t, Gp, 1, gm, logn - 1, p, p0i);

  // f and g in the NTT representation.
  for (let u = 0; u < n; u++) {
    t[ft + u] = modpSet(f[u], p);
    t[gt + u] = modpSet(g[u], p);
  }
  modpNTT2(t, ft, 1, gm, logn, p, p0i);
  modpNTT2(t, gt, 1, gm, logn, p, p0i);

  // The unreduced F and G in ft and gt.
  for (let u = 0; u < n; u += 2) {
    const ftA = t[ft + u];
    const ftB = t[ft + u + 1];
    const gtA = t[gt + u];
    const gtB = t[gt + u + 1];
    const mFp = modpMontymul(t[Fp + (u >> 1)], R2, p, p0i);
    const mGp = modpMontymul(t[Gp + (u >> 1)], R2, p, p0i);
    t[ft + u] = modpMontymul(gtB, mFp, p, p0i);
    t[ft + u + 1] = modpMontymul(gtA, mFp, p, p0i);
    t[gt + u] = modpMontymul(ftB, mGp, p, p0i);
    t[gt + u + 1] = modpMontymul(ftA, mGp, p, p0i);
  }
  modpINTT2(t, ft, 1, igm, logn, p, p0i);
  modpINTT2(t, gt, 1, igm, logn, p, p0i);

  Gp = Fp + n;
  const t1 = Gp + n;
  t.copyWithin(Fp, ft, ft + 2 * n);

  // The Babai reduction: F*adj(f)+G*adj(g) and f*adj(f)+g*adj(g) are
  // computed modulo p, with the NTT.
  const t2 = t1 + n;
  const t3 = t2 + n;
  const t4 = t3 + n;
  const t5 = t4 + n;

  // The NTT tables in t1 and t2 (t2 is not kept).
  modpMkgm2(t, t1, t2, logn, PRIMES[1], p, p0i);

  // F and G in the NTT representation.
  modpNTT2(t, Fp, 1, t1, logn, p, p0i);
  modpNTT2(t, Gp, 1, t1, logn, p, p0i);

  // f and adj(f) in t4 and t5, in the NTT representation.
  t[t4] = t[t5] = modpSet(f[0], p);
  for (let u = 1; u < n; u++) {
    t[t4 + u] = modpSet(f[u], p);
    t[t5 + n - u] = modpSet(-f[u], p);
  }
  modpNTT2(t, t4, 1, t1, logn, p, p0i);
  modpNTT2(t, t5, 1, t1, logn, p, p0i);

  // F*adj(f) in t2, and f*adj(f) in t3.
  for (let u = 0; u < n; u++) {
    const w = modpMontymul(t[t5 + u], R2, p, p0i);
    t[t2 + u] = modpMontymul(w, t[Fp + u], p, p0i);
    t[t3 + u] = modpMontymul(w, t[t4 + u], p, p0i);
  }

  // g and adj(g) in t4 and t5, in the NTT representation.
  t[t4] = t[t5] = modpSet(g[0], p);
  for (let u = 1; u < n; u++) {
    t[t4 + u] = modpSet(g[u], p);
    t[t5 + n - u] = modpSet(-g[u], p);
  }
  modpNTT2(t, t4, 1, t1, logn, p, p0i);
  modpNTT2(t, t5, 1, t1, logn, p, p0i);

  // G*adj(g) is added to t2, and g*adj(g) to t3.
  for (let u = 0; u < n; u++) {
    const w = modpMontymul(t[t5 + u], R2, p, p0i);
    t[t2 + u] = modpAdd(t[t2 + u], modpMontymul(w, t[Gp + u], p, p0i), p);
    t[t3 + u] = modpAdd(t[t3 + u], modpMontymul(w, t[t4 + u], p, p0i), p);
  }

  // t2 and t3 are converted back, normalized around 0, into t1 and t2. The
  // table for the inverse NTT is computed again, in t4.
  modpMkgm2(t, t1, t4, logn, PRIMES[1], p, p0i);
  modpINTT2(t, t2, 1, t4, logn, p, p0i);
  modpINTT2(t, t3, 1, t4, logn, p, p0i);
  for (let u = 0; u < n; u++) {
    t[t1 + u] = modpNorm(t[t2 + u], p);
    t[t2 + u] = modpNorm(t[t3 + u], p);
  }

  // The work area is now:
  //   F (NTT representation) (Fp)
  //   G (NTT representation) (Gp)
  //   F*adj(f)+G*adj(g) (t1)
  //   f*adj(f)+g*adj(g) (t2)
  // t1 is divided by t2, with the FFT, as the result is rounded.

  // f*adj(f)+g*adj(g) is self-adjoint: its FFT representation is real,
  // and only the first half is kept.
  const rt2 = new Float64Array(n);
  const rt3 = new Float64Array(n);
  for (let u = 0; u < n; u++) {
    rt2[u] = t[t2 + u] | 0;
    rt3[u] = t[t1 + u] | 0;
  }
  FFT(rt2, logn);
  FFT(rt3, logn);

  // (F*adj(f)+G*adj(g))/(f*adj(f)+g*adj(g)), rounded, in t1.
  polyDivAutoadjFft(rt3, rt2, logn);
  iFFT(rt3, logn);
  for (let u = 0; u < n; u++) {
    t[t1 + u] = modpSet(rint(rt3[u]) | 0, p);
  }

  // The work area is now:
  //   F (NTT representation) (Fp)
  //   G (NTT representation) (Gp)
  //   k (t1)
  // F-k*f and G-k*g are computed.
  modpMkgm2(t, t2, t3, logn, PRIMES[1], p, p0i);
  for (let u = 0; u < n; u++) {
    t[t4 + u] = modpSet(f[u], p);
    t[t5 + u] = modpSet(g[u], p);
  }
  modpNTT2(t, t1, 1, t2, logn, p, p0i);
  modpNTT2(t, t4, 1, t2, logn, p, p0i);
  modpNTT2(t, t5, 1, t2, logn, p, p0i);
  for (let u = 0; u < n; u++) {
    const kw = modpMontymul(t[t1 + u], R2, p, p0i);
    t[Fp + u] = modpSub(t[Fp + u], modpMontymul(kw, t[t4 + u], p, p0i), p);
    t[Gp + u] = modpSub(t[Gp + u], modpMontymul(kw, t[t5 + u], p, p0i), p);
  }
  modpINTT2(t, Fp, 1, t3, logn, p, p0i);
  modpINTT2(t, Gp, 1, t3, logn, p, p0i);
  for (let u = 0; u < n; u++) {
    t[Fp + u] = modpNorm(t[Fp + u], p);
    t[Gp + u] = modpNorm(t[Gp + u], p);
  }
  return true;
}

/**
 * Solves the NTRU equation f*G - g*F = q. false is returned on a failure,
 * which includes the case where the absolute value of a coefficient of F or
 * G is greater than lim. G is computed, but not returned, if it is null.
 */
function solveNTRU(
  logn: number,
  F: Int8Array,
  G: Int8Array | null,
  f: Int8Array,
  g: Int8Array,
  lim: number,
  t: Uint32Array,
): boolean {
  const n = 1 << logn;

  if (!solveNTRUDeepest(logn, f, g, t)) {
    return false;
  }

  // For logn <= 2, the coefficients are too large for
  // solveNTRUBinaryDepth0() and solveNTRUBinaryDepth1().
  if (logn <= 2) {
    for (let depth = logn - 1; depth >= 0; depth--) {
      if (!solveNTRUIntermediate(logn, f, g, depth, t)) {
        return false;
      }
    }
  } else {
    for (let depth = logn - 1; depth >= 2; depth--) {
      if (!solveNTRUIntermediate(logn, f, g, depth, t)) {
        return false;
      }
    }
    if (!solveNTRUBinaryDepth1(logn, f, g, t)) {
      return false;
    }
    if (!solveNTRUBinaryDepth0(logn, f, g, t)) {
      return false;
    }
  }

  if (G === null) {
    G = new Int8Array(n);
  }

  // F and G are at the start of the work area, one word per coefficient.
  if (
    !polyBigToSmall(F, t, 0, lim, logn) ||
    !polyBigToSmall(G, t, n, lim, logn)
  ) {
    return false;
  }

  // The NTRU equation is verified modulo a small prime, with the NTT, which
  // is enough as all the elements are short.
  const Gt = 0;
  const ft = Gt + n;
  const gt = ft + n;
  const Ft = gt + n;
  const gm = Ft + n;

  const p = PRIMES[0];
  const p0i = modpNinv31(p);
  modpMkgm2(t, gm, 0, logn, PRIMES[1], p, p0i);
  for (let u = 0; u < n; u++) {
    t[Gt + u] = modpSet(G[u], p);
    t[ft + u] = modpSet(f[u], p);
    t[gt + u] = modpSet(g[u], p);
    t[Ft + u] = modpSet(F[u], p);
  }
  modpNTT2(t, ft, 1, gm, logn, p, p0i);
  modpNTT2(t, gt, 1, gm, logn, p, p0i);
  modpNTT2(t, Ft, 1, gm, logn, p, p0i);
  modpNTT2(t, Gt, 1, gm, logn, p, p0i);
  const r = modpMontymul(12289, 1, p, p0i);
  for (let u = 0; u < n; u++) {
    const z = modpSub(
      modpMontymul(t[ft + u], t[Gt + u], p, p0i),
      modpMontymul(t[gt + u], t[Ft + u], p, p0i),
      p,
    );
    if (z !== r) {
      return false;
    }
  }
  return true;
}

/**
 * Whether (g, -f) and its orthogonalized vector are short enough: the
 * bounds which the sampler of signing relies on, as the standard deviations
 * which it is given are in the range it supports only for such a basis.
 *
 * Key generation keeps only the f and g which pass this, and a private key
 * which is imported has to pass it as well. rt1 and rt2 are work areas of n
 * values, and rt3 of n/2: they are left with values which depend on f and g.
 */
export function isShortBasis(
  f: Int8Array,
  g: Int8Array,
  logn: number,
  rt1: Float64Array,
  rt2: Float64Array,
  rt3: Float64Array,
): boolean {
  const n = 1 << logn;
  // The bound is 1.17*sqrt(q): the squared bound is
  // (1.17^2) * 12289 = 16822.4121, and the squared norm of (g, -f) is an
  // integer.
  const normf = polySmallSqnorm(f, logn);
  const normg = polySmallSqnorm(g, logn);
  const norm = ((normf + normg) | -((normf | normg) >>> 31)) >>> 0;
  if (norm >= 16823) {
    return false;
  }

  // The norm of the orthogonalized vector, which is
  // (q*adj(f)/(f*adj(f)+g*adj(g)), q*adj(g)/(f*adj(f)+g*adj(g))).
  polySmallToFp(rt1, f, logn);
  polySmallToFp(rt2, g, logn);
  FFT(rt1, logn);
  FFT(rt2, logn);
  polyInvnorm2Fft(rt3, rt1, rt2, logn);
  polyAdjFft(rt1, logn);
  polyAdjFft(rt2, logn);
  polyMulconst(rt1, 12289, logn);
  polyMulconst(rt2, 12289, logn);
  polyMulAutoadjFft(rt1, rt3, logn);
  polyMulAutoadjFft(rt2, rt3, logn);
  iFFT(rt1, logn);
  iFFT(rt2, logn);
  let bnorm = 0;
  for (let u = 0; u < n; u++) {
    bnorm += rt1[u] * rt1[u];
    bnorm += rt2[u] * rt2[u];
  }
  // Not NaN either, which a division by zero gives.
  return bnorm < 16822.4121;
}

/**
 * Generates a key pair (Zf(keygen)).
 *
 * f and g are sampled with the Gaussian distribution until:
 *
 *  - their resultants with X^N+1 are odd;
 *  - the norm of (g, -f) and the one of the orthogonalized vector are not
 *    greater than 1.17*sqrt(q);
 *  - f is invertible modulo X^N+1 modulo q: then h = g/f;
 *  - the NTRU equation f*G - g*F = q has a solution with small
 *    coefficients.
 *
 * @param rng A SHAKE256 context which is in the squeeze phase.
 * @param f The output f: n = 2^logn coefficients.
 * @param g The output g.
 * @param F The output F.
 * @param G The output G, or null if it is not needed.
 * @param h The output public key (values from 0 to q-1), or null if it is
 * not needed.
 * @param logn The base-2 logarithm of the degree, from 1 to 10.
 */
export function keygen(
  rng: Keccak,
  f: Int8Array,
  g: Int8Array,
  F: Int8Array,
  G: Int8Array | null,
  h: Uint16Array | null,
  logn: number,
): void {
  const n = 1 << logn;

  // The size of the work area of the C code (FALCON_KEYGEN_TEMP_*), in
  // 32-bit words.
  const tmp = new Uint32Array(logn <= 2 ? 17 * n : 7 * n);
  const rt1 = new Float64Array(n);
  const rt2 = new Float64Array(n);
  const rt3 = new Float64Array(n >> 1);
  const h2 = h ?? new Uint16Array(n);
  const buf = new Uint8Array(8);

  for (;;) {
    // The sum of the coefficients of f, and of g, is odd: the resultant
    // with X^N+1 is odd, which the solver of the NTRU equation needs.
    polySmallMkgauss(rng, f, logn, buf);
    polySmallMkgauss(rng, g, logn, buf);

    // All the coefficients must be within the bounds of MAX_fg_BITS, so
    // that the key can be encoded. This is not constant-time, which is not
    // a problem: f and g are discarded on a failure.
    let lim = 1 << (MAX_fg_BITS[logn] - 1);
    for (let u = 0; u < n; u++) {
      if (f[u] >= lim || f[u] <= -lim || g[u] >= lim || g[u] <= -lim) {
        lim = -1;
        break;
      }
    }
    if (lim < 0) {
      continue;
    }

    if (!isShortBasis(f, g, logn, rt1, rt2, rt3)) {
      continue;
    }

    // The public key h = g/f mod X^N+1 mod q: f may not be invertible.
    if (!computePublic(h2, f, g, logn)) {
      continue;
    }

    // The NTRU equation gives F and G.
    lim = (1 << (MAX_FG_BITS[logn] - 1)) - 1;
    if (!solveNTRU(logn, F, G, f, g, lim, tmp)) {
      continue;
    }

    break;
  }
}
