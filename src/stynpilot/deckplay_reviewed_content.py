"""Dev37: exact reviewed content pins for the pinned DeckPlay source tree (deckplay_snapshot._REVIEWED_TREE).

Every individual scanner finding in these 112 blobs was classified by hand on 2026-11-28 (the private plan keeps the
per-file ledger). None is a credential: code expressions and environment lookups, synthetic test fixtures and
placeholder URLs, embedded PNG test images, a lockfile integrity hash, links, paths and environment-variable names, and
Supabase *publishable* keys, which are browser keys by design (row-level security protects the data, not the key).

A pin admits one blob only when the tree, the path, the raw bytes AND the scanner's exact finding counts all match, so
any byte change, a different path or tree, or a scanner change that finds something new refuses the file again.
Keys: (SHA-256 of the Git path, SHA-256 of the raw blob); values: the exact findings. A path may have more than
one reviewed blob (one per reviewed tree), and a pin for one never replaces another.
"""

REVIEWED_CONTENT = {
    # url/path 2
    ("00179b1500583cc77578e2bac1888d884e3e2cc46c8ca3ade6f383d6a6a9e2d0",
     "92e9d11b3efc96e58483c8bf321ddf4eb9b3bc4259aefd369cd5c613ecac17d7"): (("random-string", 2),),
    # lockfile-integrity 5
    ("053150b640a7ce75eff69d1a22cae7f0f94ad64ce9a855db544dda0929316519",
     "90f2f95e892d28ed7dfee4538b529ee99e1709f368b9d6c96e44be05addd5841"): (("random-string", 5),),
    # code 14, fixture 3, publishable-key 1
    ("0eb547304658805aad788d320f10bf1f292797b5e6d745a3bf617584da017051",
     "68c0cace8690c628b548838e6faa38152b43253124ed1b48f6b5a49f0ea3d217"): (("random-string", 4), ("secret-assignment", 14)),
    # env-lookup 1, fixture 1, publishable-key 1
    ("0f8e180a2d9305f7a260b1e3b0156f810a33b2a339dbb96910c04ab5dc8f50ff",
     "9c3fc4d2043ae3c89ceb70c462b38733a3be4f0f3e539a478ced012501c36b4a"): (("random-string", 1), ("secret-assignment", 2)),
    # code 1, header-template 1
    ("110414d7c9a738b3bb746bf92ebc8fe206da6912f47619dd149e053c61854db4",
     "a84f7d70ade121ed7fadaf41a7fb58ec3ca13824d3f249c6feb2c07f0716de7d"): (("secret-assignment", 2),),
    # publishable-key 2
    ("1191d956c45e2da4b9f19aeb5db2cdbec2391b81f2be0db6d4c23b5f6eb84754",
     "4afb1b260c30f3fb24f5fc0612f008aef42fd1475042e75e7595249c963b092e"): (("random-string", 2),),
    # code 1, fixture 1, png-fixture 1
    ("15fd12909dd85c6ba412d71fd5b515c9971b6a5737cc986e9219410d2c0679ea",
     "0e4203fa43e5070c1b6ece9f0d2d46c0a474cdb51a2e4c7b3474df8faea2f3fe"): (("random-string", 1), ("secret-assignment", 2)),
    # code 7, env-name 2, publishable-key 3
    ("188015145c0150f4682f5517a5912c272e1caec29dc46680c0201ebe692f5964",
     "35917464915ebf5e394c87eefa49d5b39db5cf8ce2354d277c7851c1c6e69391"): (("random-string", 5), ("secret-assignment", 7)),
    # code 1, env-lookup 1
    ("18e84107410ebdfe8bbae3c4591e1dc91d18c9c4cb6932ae1e0f60cd397ea82d",
     "79d49dd87869a4a9cf65b21428dc743554ce593f7814ebf804eb9aecb51ea521"): (("secret-assignment", 2),),
    # url/path 5
    ("1eaeed8447e12d8a289e721522d57cc3276607b35f68efc70aa7c0c54d87625f",
     "4e798c562cffcbb7b18e93f196abcc5667e51e543a16db120d489cc7115b8d7c"): (("random-string", 5),),
    # url/path 2
    ("20412ba147ec8572ddad3f0de516d6e5cb2e155332fc038b739a3b7f89019c85",
     "5f11fa5b9f4daea236f976d4cb9333b059acf13aac350ae5de3fa49f0c60d5ca"): (("random-string", 2),),
    # url/path 1
    ("20dce3086e16529a825f5c5c9fb9539551c08dcfae4f2a529381427fb9edbb8e",
     "5390edcbc875d3fe40ad6772ff3d10f11ec7f2a8152946f79b4f368672a30396"): (("random-string", 1),),
    # code 1
    ("224d6a5ee9d224b6e9dd8d21a84122df2715c76a9b22c16c6042b369913b0fa2",
     "747de27764f19dbf9e0bcc0f9f501029ff8065e21b2289f217ca38ab8392194f"): (("secret-assignment", 1),),
    # fixture 1, fixture-url 2, url/path 1
    ("23af1cda063f52ca2cd34b96c9252e67f3ec1484acc7d6dc2341aeda20477d30",
     "19aa8d6e62ef9f127621038625549c8a157e1bdb1ad13d0d7bed18201b5fa9bb"): (("random-string", 1), ("secret-assignment", 1), ("url-password", 2)),
    # code 4, env-lookup 2, header-template 2
    ("28351228c69428179a33d3339110373d43d926e26d988d543d0db309c28d9903",
     "c2ef0d582a62a2b496c3bbb7387ecf5219a895f7116742a54bdb4b15a0e02bf7"): (("secret-assignment", 8),),
    # code 1, env-lookup 1
    ("29eadbb756cb5a5667bba9e22e86d4a211b4f2ffb71a42eb80acda4f4cf1d0e6",
     "c67e6abc8f024434f6adc1dd4457e77af60522bae3b46c081f6b8b3de5a126a4"): (("secret-assignment", 2),),
    # code 1, url/path 1
    ("31140c6efa27536925f62d8e853a0aea3b3d12a4f276fe9dc0bc55ceee808c86",
     "58d2c504e17db20f70a1949962f63ef270e9426e28b79a6304a1c21b4cddd354"): (("random-string", 1), ("secret-assignment", 1)),
    # url/path 1
    ("34284017eb0818a0d683a2ef2c957fa6be7ff9aea6324bfdd035f7811efe0b8c",
     "876007f0fe6d9769b2c29eed9c3e6ce74996de7084ee637f34637c64cbd83fac"): (("random-string", 1),),
    # code 1
    ("34370e88e0aa39bc7c8843746c13b791f511c25794cade009ed32950d4e76098",
     "56ba1fa718234aca710fac5d500d968bf8c28a4f13fb7322ba02f47fab5dfd6d"): (("secret-assignment", 1),),
    # code 2, env-lookup 1
    ("3bc423990b73e859e63783adfc1d84e3efa09b2f11dbf337f2ff7a8032d3974c",
     "328ffa0d13794bea9c56041909b222d999331b54cd75e93a9d5da0703fd5fced"): (("secret-assignment", 3),),
    # code 1, header-template 1
    ("3cc5e33e296b7be9d5e8142cd16b62d6b8b8df219b8a85ece8dc7bf950dfb467",
     "576637602e7fc3af68619eedf4b13bd43e8ca48888a0579793b6f658b5782a39"): (("secret-assignment", 2),),
    # code 1, env-lookup 1
    ("3fba85575cb2d24344e701ebba740524eba07acf081b21ec433fd3a99b73b8e1",
     "bfee95f7949db2ddb5ab37bca27ac98b211e0521f449757aa3699c29fd08274f"): (("secret-assignment", 2),),
    # code 1, header-template 1, publishable-key 1
    ("40fd208f676cfa6f6425715363ef8919f2a0abe287b2d5cb8c5ec0c821b91243",
     "389bf2a304a9ee8b6653684b8089239f273ab79121c294309d7ac7a36407b72f"): (("random-string", 1), ("secret-assignment", 2)),
    # png-fixture 2
    ("412c783fe9e36064cb13fcbc1b5c1354a9c2afef767911a1c171d9faca091774",
     "e7cc3437ed85effd285085dc24dc1bee497af9d1e92f28deeeae2e866bd131c8"): (("random-string", 2),),
    # code 1, env-lookup 2, header-template 1, publishable-key 1
    ("43400a4575d6dc2d2a6c85d220855f17b1f687158827e4b2c04fbea1d22b50f6",
     "3175b4871e99369d3de2c1eacd9673de9d6acd0828b7dbed209178a97a2fe741"): (("random-string", 1), ("secret-assignment", 4)),
    # code 3, env-lookup 1
    ("567057105670b1e8ec4fed1961e8d27b61a7c09171b29848d441d39a7cf12541",
     "7415c48821cc2ed7a2e158242b19cc68388b5078271a514c7f30ce69ea822b25"): (("secret-assignment", 4),),
    # url/path 1
    ("573102ffa1f6b49b372c1721f6571216e2f7fc796c49d40b1028bc0d5b221f69",
     "5d859fdaaed0ad0c191a81e3bc9f50d6085b591cbf9c536ee2c4185109373577"): (("random-string", 1),),
    # code 1, env-lookup 1, png-fixture 1
    ("5b950dc84ce2cb8d27b7c173f7088116523eb3fe605ad1c402274cb9e6f06b79",
     "3f5e8df42a29224ae0dbfe229ceacfda98e7809b7fd79387a00daa74168ba96b"): (("random-string", 1), ("secret-assignment", 2)),
    # url/path 4
    ("5f73ac49b284d1e56f81d437e30f007b7e83f1dbba27d24e41458605a4d9aca4",
     "60f370f09d09735f6589e4369367bb3a61f5fefc3739e8277e35f1539270610c"): (("random-string", 4),),
    # publishable-key 1
    ("613eb2a31ed3c0d6c09289f4105ea6a33421b1d87dea379a8711e3a306b3a03f",
     "0d47478fd3c4158b14685443e6569028c06c8cc270f873ba44e08063ab791c88"): (("random-string", 1),),
    # code 3, env-lookup 1, header-template 2, png-fixture 1
    ("644255689970dc7ad88d78924b492ef7482690d266a22c66ab0c21744a2b0e4d",
     "23a5b19b1ffcabc1874cf9e345956c0593ee227c64f0dad9fbb968997e6e2967"): (("random-string", 1), ("secret-assignment", 6)),
    # png-fixture 2
    ("668711c0374fd3888f83898d2a22026656489886a2be242377f6fb2e7862c74b",
     "1b2ee19dd2679c8508e5980a29507832dca299d29c4d740d21124a0fca4f278c"): (("random-string", 2),),
    # code 1, env-lookup 1
    ("69be10be56d2f8b5e7ea3f7e02793339788350fc9b310766537e91febb5f4e8b",
     "e225c0f985b9413aa268064491e9d1a05fa09582108edfcf94325087a6f21b65"): (("secret-assignment", 2),),
    # url/path 2
    ("6bfe4c8aade956089882e113643b63c12a2e7a52483edd411fedcf668e9b3fbc",
     "acee23d832e65a7c949b4d3b32c14fd85aff13ddc7a0549d9a968d8a5d9945d5"): (("random-string", 2),),
    # url/path 2
    ("70dec6c3dc3a0f6635ee17b433fcc9b71edf3a1e9b40a9833a90f245dfe6ed10",
     "1823fb020279379a6e742d16d510da04b97463618eeb9a901660b5ce6df41f1f"): (("random-string", 2),),
    # code 2, url/path 12
    ("721cad7a0adb3b08c60a40db355ca9b8bf31b639ed4f83832563dee24677f9dc",
     "de5dceca89b12d82269bf90490722bf3a8ff76022a0a68ef47ecb24ccae92906"): (("random-string", 12), ("secret-assignment", 2)),
    # code 4, fixture 4
    ("73322170d7ba485e3d274fad9360f4d7b3979210e5b3392e6655c40b0d64e102",
     "12e75d9804189d47de80a5281d0d7fee090621dc0dfcc427e163f5bc49b019ce"): (("secret-assignment", 8),),
    # url/path 20
    ("761e16cbb7faefd1546262863704b1bd4e7121e0767c92db7eebd092397c0071",
     "771226d518d6c59263fa5ec7283f312693f43060b341a375af6b2770d475f25f"): (("random-string", 20),),
    # publishable-key 1, url/path 1
    ("784c07400aac88fb3330533dc9f86b305c978563b8c2ed53cde228f8e5f01777",
     "74490ab875b42d40857f7fffe1b44032d49bef88be63248a7207bd293d0f0976"): (("random-string", 2),),
    # code 6, env-lookup 2, fixture 1, header-template 6, png-fixture 1, publishable-key 1
    ("7acdfc1723ecde2feeeb4706b03b090316949cfdb10976e6f24345c0a393331c",
     "37ee2d8f75baadfc9d370b104a77b4093092cfcd386742f0a80a3bb41ab2b0d8"): (("bearer", 1), ("random-string", 2), ("secret-assignment", 14)),
    # url/path 1
    ("7b189834b770a9fbffef87ae2bcac40a932fe2dc31fca56bcbee0fbd20270c8b",
     "5fad110aa925a7f81e8814fa149348fcad6420f93a626b38bf12f53a7be28dfb"): (("random-string", 1),),
    # code 2, env-lookup 1
    ("7cad3335e6c8b3a60b45349b22cbba6f9870ec928f8e13fe2bc048b1d212210f",
     "46f8ea7b524b6a565b17f14bd98f1e26ba9c47e61e174b205704bfd661e726c1"): (("random-string", 1), ("secret-assignment", 2)),
    # url/path 2
    ("7d0720edf6fa9a1810f3ca7c336f70f73af6390d85c5c848113a4d4dd9a9d13b",
     "d0ec8ed4552f16dd83176bc13eb572200e06cc779244457a52ff46105c26ec27"): (("random-string", 2),),
    # header-template 2
    ("7dd60736da41b805651690869c6aee111bf71a692293513e0e9faf0ee1e72486",
     "09a954640227cdcd91d4e5a2c59d39be6f085861d912e408f0feeb4f650f6f16"): (("secret-assignment", 2),),
    # fixture 1
    ("8136853bc86434614cf82e81039f95fa0edd66a3a68b3be913c0920f88fea323",
     "02eb58d1299e787604b1e0d34ceca06e76580ae4cfeb9448dfa00e1fb5353818"): (("secret-assignment", 1),),
    # code 3, env-lookup 3
    ("82d2664f356a70a98798c1ccac0fa851af96e452fc40053c680d71f394af5914",
     "1a2e5718059c6af83932029ba22f49a1f4cca96d810002ba246003880c34c86c"): (("secret-assignment", 6),),
    # code 1, header-template 1
    ("82d34868d775f7d8e08fa78f02e41e77ef7290e735091be73efa0fe7a3f8bcf0",
     "cf26d807f42ecec11974fb020e31ecb124fbff941e9cbcd13b6313632f576de3"): (("secret-assignment", 2),),
    # publishable-key 1
    ("84c2b8fb3241f90c628dc98fad332cad25945234f541384c5bbdf212a524f5e8",
     "9d35e14c2a338d0ec3f4bd0138687a17ad3890f64b744278c96a4d4775e6ed51"): (("random-string", 1),),
    # url/path 2
    ("8607cd27b9b3a526984393f089cbdf175e0f80077521ddb9ffa4f42cc04ccb11",
     "50ee933f5b8d6d2e04cc8286f9f6bf8889046695e5006c2dc7d79c29ba14baf3"): (("random-string", 2),),
    # url/path 2
    ("8651c29169b7e3f16eeba6acb3aaa172deb210e6f1c36c0ad28993a9ffc93224",
     "f6c58eaef6e95c9758038a67538a49c19d9fdda0766812b2f5e682fa9026d067"): (("random-string", 2),),
    # code 2
    ("8baaa411d3fcf8471835b9ac69c92291d9ea9c7e2f68742ed62fa9eecc37b7a1",
     "fb8dc0bca6c127341b1f1bd733740af839876a8d7464b95d0e2c09f8b3a67e0a"): (("secret-assignment", 2),),
    # code 8, url/path 19
    ("9150f699e29f9b0f87fe9bc17e89c9027b909755dc8e482cee5d2cbed0b76913",
     "543390f70f2730af1d3915e51e29cc312682910f2ba1568bf480466a0cb3b402"): (("random-string", 19), ("secret-assignment", 8)),
    # url/path 1
    ("926d94cb66a0a628196d0665b439b461323e75d6438a7351689afd25190fe57c",
     "c03c38106a8f50f4c96feabce8d18ab550b9d1de50bbcaa412835d6bf9460939"): (("random-string", 1),),
    # code 4
    ("939bfffeba2079b3ef66a100584aed12b695c0a5f609c5db0e5db40f86b8d380",
     "1235d781b16ccf43f3d70b8ef4912b072485c4ea65d626e375ee5705dfc21838"): (("secret-assignment", 4),),
    # publishable-key 1
    ("946cf3c24e0e25e101106057adba9d7a290cb1d982e9ea48a6f7b003c82e2e6e",
     "0b4e93e528e545ab04764103343bdb944b24cb40d892ef14f73e1820d1721a26"): (("random-string", 1),),
    # fixture 3
    ("96e8dcadb760c7271a65bbafd99bb4d8e47760190cb698cdbb76b1bfdf63daa2",
     "a6f8f5e1a86d0bf6cf3416b7290b58c01fbda4cd24bbf4e066c5b937608c8eac"): (("secret-assignment", 3),),
    # publishable-key 1
    ("98b468326a86981405fb6e13c66ea8cd0032c4c7e4f2816fbc42a1fa9b32e991",
     "e1d6dd8be87d4d7d0ec911fff66115c064e7661446705e8e42ce4f37c83bda06"): (("random-string", 1),),
    # fixture-url 4
    ("9d777402b0cccc6ed897fe97d0724d79c6fe8056ec971351f8c8fb3bdb75177c",
     "57f51eeadc18feb78466c8e5188ed598602cd2e8bd6723520c2d40bd2c2eadc9"): (("url-password", 4),),
    # publishable-key 1
    ("9e865af0c76d7333edf62198aa396f95669f84cf7e1cbe3a18ec78ef51dbc3bd",
     "11d7dade323d016b9d5c2fea88579517d0cdbe7b89e2dbc5f6739f1ad5191288"): (("random-string", 1),),
    # publishable-key 1
    ("a0bc678502710ebf429e4bf82ee9a629d7387b4bcce3515bd406173c4e7b4b76",
     "3a1c44c8b5ddb79e158e6600b1ed3144d614f09f86f9e2c15e04e08b50fde77b"): (("random-string", 1),),
    # url/path 1
    ("a0f08eeaec2fbe43c98e7d48ae073dc147c87e4110844bf5a98b93772b8e0100",
     "500562cd303aa368c8ceba7b513015fc35d7217e8fe40148226f02e3715e8a8b"): (("random-string", 1),),
    # code 5, fixture 4
    ("a203d38686e98370a7b7ba137d31ad6affe12c0ebdf325c04dd2c1b0ec23ff99",
     "4aedaf9dfafa56e6de17665878a2134cd91445c37520040d5b0abe51d0b39390"): (("secret-assignment", 9),),
    # url/path 34
    ("a28969535d1ac93b4213497b43936c47479f0aefe47cfa7bad90b78173e6e81e",
     "a01c9e2ff0ceecb1974583829db2e50cbddcfaa26ff666b3314b6cab23267656"): (("random-string", 34),),
    # code 1
    ("a6b5a9238037e68c7f4fbbc0afbb22de047c87171a0f143364aa54ab3f403a4f",
     "3ed3f47dd387da2e76954e19979f900c9d3173c6cc0c1eb6694af5f2f85d3672"): (("random-string", 1),),
    # code 1, publishable-key 1
    ("a7864694794e88bcbd6ff17b4bd9050f887dadc7d738096427d665269adf3991",
     "ab240f7d04a89fad965c3b14cf13bd9330eadaebef1d1eef943e1b3ca5b881db"): (("random-string", 1), ("secret-assignment", 1)),
    # png-fixture 1
    ("a7cdc959a72de77274d53837d91deb884cd2556524be49b7c31861593f6758b1",
     "709508ea5c996d90a1f84fd82fa41c99f3a1d071ae96a0a05c1d4d38fa017dfa"): (("random-string", 1),),
    # code 6, env-lookup 5
    ("a892f1e52ae805414bf0cbd7d6f991dedfc8703ee8f9591ceb4c58219bc8bf0a",
     "5b05615b92fb87a0a7ec0f308fd6ac668af7262bce232db8328515537b43a52a"): (("secret-assignment", 11),),
    # code 1
    ("a8ca41e1287fc3e656e0eb3816c88707f8ac78f7789763893dea34eb10d395db",
     "a8a41a8f4eaf13617c9499350ac28b0758309f372149689b1a92d5a093764bda"): (("secret-assignment", 1),),
    # publishable-key 1
    ("a906204e2fbb3129c822c9e78ccb8e9b7acc3a13c145eff5271061672b0ef596",
     "b2ce01db0c12158909c60738cf3262ece2e1857674111d1fc28676d47b94b265"): (("random-string", 1),),
    # code 1, url/path 1
    ("acb38be74e73fb05c01d29956e4f2b144caedb293b73fac22d9af0c49fde1849",
     "0310f6aaa1bec47eee69826ccf6f65f8d496285b20c2407f0be6ebe1594299b6"): (("random-string", 1), ("secret-assignment", 1)),
    # url/path 2
    ("ad09d1761e17d18eb1caedf2881ab0bf966b25651eb733422a9e0294b5844ed3",
     "98164ca484b193251973824e3179a3be2d9395479ff8c3e51af0d80fa9d5d7d7"): (("random-string", 2),),
    # code 2, url/path 35
    ("ae5bb4e9da48759933275574c2d3061ea64627097a2e903042ae502c81ec7cce",
     "4bd337d928099198db18081c62d639d59925a23722050eba93b475428cb8e06b"): (("random-string", 35), ("secret-assignment", 2)),
    # publishable-key 2
    ("b1e7070daafe0bbc87a19a0b46939f21dbcc89ed0c62828026f9a958b04e1d6d",
     "ac039ba0b88815b489d00de5707e765e13ed87cf0165d2be435450c61bb1901c"): (("random-string", 2),),
    # fixture 2, fixture-url 1
    ("b34730178a699a3e31dd621a5d7d4c9e98367c1e9889e900a43b6ac7598f6c92",
     "80534e3141439fbeb81f8290920845c9e83c5c2a8b7fa4e6e27a66384eb34f4f"): (("secret-assignment", 2), ("url-password", 1)),
    # header-template 1
    ("b6044528176c28c01b96ba5a7d6ffa02cd79f5ace3237573e8739efa163e1712",
     "8d4f80d7f2eee5966626eb412f928b7351c69fad2010a96c23c07632dc66266e"): (("secret-assignment", 1),),
    # code 1, env-lookup 1
    ("b8b9bfffccd9a60e31837e149a7b5a42fd529b33daf7a1217c65e8e3a8824e94",
     "1a2a356cabae8ecd933ba6e1c0aca57fb8e08e9e04f5ade5eaa1e0e67fdc6a8b"): (("secret-assignment", 2),),
    # code 2, env-lookup 2
    ("bd1c56795397bb072d9d0cbd20d5904e240e244318b8cdfb68c83464a5dc4f1e",
     "e875e7c00d113e3fb7c60cd2a44fd1dbb550ae396e1ca95adc8fc512f4701d1a"): (("secret-assignment", 4),),
    # header-template 1
    ("bda8adf06e16e236b14f7dfb8b906495f2fde5d90dea5a248a8301361845cb44",
     "ed3aac6c13706639e71c2af50d8685233ac49d620ef834ee4c331a093a2d4ad8"): (("secret-assignment", 1),),
    # url/path 5
    ("be1fb17b80fc68571b73f3b0cb32d3f9b8de2df4ce8a2acb4349cf93533387fa",
     "383aa0b020a9fc3578a3cbbe4482446bb3853a795b2ceec392f21ce2a35baf7d"): (("random-string", 5),),
    # fixture 5, header-template 2
    ("c149438d9165721da3423eb4a850be4455c63314affa42860d9807dd234c32b4",
     "ba33653e4e5836183119d0d26db9955f8a46f56db06148a2bdd6534555573e71"): (("bearer", 2), ("secret-assignment", 5)),
    # url/path 2
    ("c3aee4654d7da80170ef1003c9a7b4c10d757ea558117af7f0ce176a87d75536",
     "7161b627ec3da4c742c98e5a567467e007b3b0ff7953f1c24bdb9e7d35b6e80c"): (("random-string", 2),),
    # code 2, header-template 1
    ("c3ba3386369976a0eaa9648e4ca6ad8afb5a436f39762bc031b9fb77a80c088d",
     "11466b0d018b950260db294125d9349eef6630b14fe87bbe0b5d633bf47a19b7"): (("secret-assignment", 3),),
    # code 1, env-lookup 1, header-template 1, publishable-key 1, url/path 1
    ("c531f37721a8401cad0b9f8b3a523290c35cbe39d6f06bafd79dd57ecfb5adac",
     "4b9102ff883c31c8a61c7b4ba510ded19e4427d93ecff4ab010871962c1419ef"): (("random-string", 2), ("secret-assignment", 3)),
    # code 1, env-lookup 1
    ("c57a90e79cb8636ad1562d6df32b0304ab2df4e5d667d0cb4bbeaebe91e9d3ac",
     "f57b894cc0344c938a2b0ecfda63366327fb17dd258eb583108c09bb5b804829"): (("secret-assignment", 2),),
    # code 1, fixture 1
    ("ca5978e4c5f4c53cc3b9259bcefbc15ae8fb08e6f78358bcef00594f887cc09a",
     "56a05a4008e040f050aa632556d9b7ef2dda2660391c973e9bd15d4025cae811"): (("secret-assignment", 2),),
    # code 128, header-template 9, url/path 1
    ("caba1ea8f47b1c9e8e5d19e41e80ac0fc883ec364f182e9fcf000da222cf5e44",
     "bee24fc29228ed5a370f76a2ba1ca3c399549edad2fef23453c80148856a49af"): (("random-string", 14), ("secret-assignment", 124)),
    # png-fixture 1, url/path 1
    ("d0386b7237a065349510a3612275db54be00a26e8ae569cc175e82376fa7245f",
     "ecea71a0e2ddd207324ec2279d5f736a80d1c4db9f5aafb069a716d0f1f86afd"): (("random-string", 2),),
    # code 1, env-lookup 3
    ("d17e83d23a40f5e47d6b2a9f25d7e49c9e4df849dc7dbbe7a79e3c7276107533",
     "b08800b6c67503803289136d183076f7221fae8235eb322bc5da2b8c507e7553"): (("secret-assignment", 4),),
    # code 1
    ("d2b2efadfd961be772bc88d1dc82cdfe53dedf7113f7c5484cbed0db977d757c",
     "ff8d5f9cb2c6e9ee64174cdf2ac3c3d21cf194cab5b6a1a9e2184c4501591af9"): (("secret-assignment", 1),),
    # env-lookup 1, fixture 1
    ("d37dcb5f38e81eb87f89c08c6441b6ade5121860570aae0a7c82c8190347f646",
     "a51e322b812846f90725d0d6270b6c85d7150755d0776edbf935eb74d7dbf2d2"): (("secret-assignment", 2),),
    # code 2, fixture 3
    ("d8fa3026af68a9d30cb5947e22959bb59eafdd0cf94ceeea79bfda60d34f09f7",
     "c24be5e9c21879fadb86b477c355b6751f49d73f76ed96e39170f80ba7e2c7c7"): (("secret-assignment", 5),),
    # code 1
    ("d93b0dfadfc97d8fad1d4e3fcf33820096724aa9cf23a856c4a63b1c70989086",
     "ad92de69bf705a9acfbbe342673e8e82f96e21840a9ada6909ce58988557996b"): (("random-string", 1),),
    # code 1, env-name 4
    ("dca7f22fee26e90d3c6b8ddee2649d1507079916fdd8d5ba97c47fb77ffc852a",
     "bfbf8c87f748870759a6f35c4c4daead305ff6f00c844710ff0714077461bc0a"): (("random-string", 4), ("secret-assignment", 1)),
    # url/path 1
    ("e239a4186bbe61ecf5a32260c2bc4c054b05d5af668d28a790a2232b8065f6ed",
     "a0991fdb798ca5f3bfb3a0b334731dcb8a4b90ad10e75cde32aa407c0e26feb0"): (("random-string", 1),),
    # code 2
    ("e2545852a7abfb0555349d2ff84ed0aefd857c554b9daaaf36c35818a05d937b",
     "845a7fa4d642688836965303fb0ffceabb8ca3731d0e667d9015b8a1453ef1ab"): (("secret-assignment", 2),),
    # url/path 2
    ("e3be1849fb3a87bd0307746d1f323ad14e4cf63a1016e5f0db1a5511d955ba0c",
     "7d857e46cdc04c791b7b4b6e7af17b70c75b72929d12414742f20d50d1f32964"): (("random-string", 2),),
    # code 1, env-lookup 1
    ("e4a1f867c2953caacd3fc06bfbd77064eb12421f9c4dae5d4e965a94f99ce377",
     "da5393d80f4992db669db0567b116c2ae362ed3fbfda2de11e1a425ab11eb107"): (("secret-assignment", 2),),
    # prose 1, url/path 303
    ("e8ffe57f5af8c74b8d0e596d9150a6d967b498a8c09dbe99afa305fb2df4fa58",
     "63bf45b0ee2c0cfe84b94a78a8c40924f90086a7dd2cc72ff68ea3542e77735f"): (("bearer", 1), ("random-string", 303)),
    # code 2, publishable-key 1
    ("e9b84ef60c351f9a618c778f809dac2bf390e1359012c498de5e87ac7eb879cc",
     "da39d31f890b6095373c306014c377e6aac536b138016ec922c0c90a4579c91c"): (("random-string", 1), ("secret-assignment", 2)),
    # code 2, env-lookup 2
    ("ea014ccf1085280c36495f49336f280e5c9d918102550ab06f02ef70069248fa",
     "c9151b7aeb327245d077b4cd36c9bd3cbae7a0aa0ba6a256161ffcb4cca5d445"): (("secret-assignment", 4),),
    # url/path 11
    ("eb207cd0fe06617df351b315c12c8311ce2567dc4d58b12468714fd0593bef63",
     "57b3f08b1cceacdc8e4ee771f5aff582ef44921d5bfaab2dea7d74bb310096fb"): (("random-string", 11),),
    # url/path 1
    ("ed49d1dda0c762078e9c22eae0f2e3bcfba1de6c12d9ebf8dc9f8c7cb97a1ba4",
     "3270c0f6b329a7892186a20ba655097857fda1b38bf120647aef8712b25b6a2f"): (("random-string", 1),),
    # fixture 1
    ("ed9f77abd81ca2cf0da93506a282a7f655254752eb73e487707475b8965cdc6b",
     "fd07cfcdd3ecdf0c7ebf33adce4fff3565c499ce7ecf06a81fe195139e9dcc7e"): (("secret-assignment", 1),),
    # png-fixture 1
    ("f08c9b5bd507e3bf5c7482a9fa904793bc6ff78eaee72aa1b06a1785c7f94ea5",
     "fac45d50381afdce7c940f8aa311a8b59f25db42762d22496cb5068d742a504b"): (("random-string", 1),),
    # code 1
    ("f3d234b136ddc7cbdab9a73820abfb7ab8aa7e1bce63c9298d22fda32d6f5211",
     "76147128e7b495d5fd96100dd4ee7051b390a5d96494b5740e1f5921e4366d62"): (("secret-assignment", 1),),
    # code 1, env-lookup 1
    ("f43842a02dd11cd5b0c8686f274f31adf0e40f2c113d4aa4458d180d1d1d887f",
     "f0d9cfc1540eed475d790ae273e3765ecb7016d8646493635b554b7b0615e5ab"): (("secret-assignment", 2),),
    # code 1, env-lookup 1, png-fixture 1
    ("f4e24511fe870b4d75302508a3ed2bca7019fc30afdf70c0b5fdd53eb85dcaa9",
     "e01a648c27fa8721c44eab2904e6c97f6d7ce0d70f26f8ce73529a6671dc3bfb"): (("random-string", 1), ("secret-assignment", 2)),
    # env-name 1
    ("f4f6d4853ac017aba2302da51d764f0f767ddbdb0e8899e776ea903e1875dc00",
     "70e6c37521af8b765222448843480301fd14734d3952c18384e9ba1db9b98fe6"): (("random-string", 1),),
    # url/path 4
    ("f7db56ab31c7bff53635b0e93668c90ee1e231e8b92846433b0ac6fe8378a773",
     "083e3cba221f620bb9b03c6420af948cebb8665f90e275c332015b097232a9dc"): (("random-string", 4),),
    # url/path 5
    ("fa4c3cf9be72a4b52c2103d69e6106c4f0c043ba4c845428fd8e8bd167d3c186",
     "1f556949e895ae825a8f1520d7af455387ae4cf11c3bac5bd8a26b86697957c0"): (("random-string", 5),),
    # code 1, header-template 1
    ("fb1f689a3d57924313882d04e46fda4f25029bc560e528d799a88c1bc916d031",
     "55e1954c05a3364f74a77b73d601162da8399759c188cf911bfc0703c8afbba5"): (("secret-assignment", 2),),
    # fixture 1
    ("fd7831affc192ddb9e388f5f756767196fc0d7e387da6bff04bcd3986c17d7b4",
     "73a5d87306dd8355dde0ffdb5fa712f4689e2ba787a55f46cab0634e94740f16"): (("secret-assignment", 1),),
    # url/path 2
    ("087d01ead2f4f7f40ca3c18657162cbeb3aa0160447ab5a8c40c543725b316c6",
     "fd09746ce1183b0794e81be511f92df9d2491b031b9047f91cf64f984f82c230"): (("random-string", 2),),
    # code 21, publishable-key 1
    ("0eb547304658805aad788d320f10bf1f292797b5e6d745a3bf617584da017051",
     "bca07766540cec3fa80ff09c5fd2f3dbd8c89f5652707a4e191a2ba215a7a088"): (("random-string", 6), ("secret-assignment", 16)),
    # env-name 1, publishable-key 4, workflow-permission 7
    ("188015145c0150f4682f5517a5912c272e1caec29dc46680c0201ebe692f5964",
     "6f00a1af5230e62d94533de8df5874478aed0e4b310365d90f25d1c800df846e"): (("random-string", 5), ("secret-assignment", 7)),
    # code 2, env-lookup 2
    ("18e84107410ebdfe8bbae3c4591e1dc91d18c9c4cb6932ae1e0f60cd397ea82d",
     "b6acefef148218dd294ea2da84b13257c0f67a6bdc2cda4f58ee5bae98eb2ddb"): (("secret-assignment", 4),),
    # code 2, env-lookup 2
    ("29eadbb756cb5a5667bba9e22e86d4a211b4f2ffb71a42eb80acda4f4cf1d0e6",
     "cb609a67c4cc4126db7ee907944a419b402ca4375d9da081cf19084a3996790d"): (("secret-assignment", 4),),
    # code 1, publishable-key 1
    ("a7864694794e88bcbd6ff17b4bd9050f887dadc7d738096427d665269adf3991",
     "5a1d3c15b90ce10298594ce8c8c99181c17c5b9b87f93a679038b4543f886841"): (("random-string", 1), ("secret-assignment", 1)),
    # publishable-key 1
    ("a906204e2fbb3129c822c9e78ccb8e9b7acc3a13c145eff5271061672b0ef596",
     "27ea04fefe36cdb22862682cb3726fb47fd8d2c82d156264dd34ea2402f59f8a"): (("random-string", 1),),
    # publishable-key 2
    ("b1e7070daafe0bbc87a19a0b46939f21dbcc89ed0c62828026f9a958b04e1d6d",
     "58b8351f59d8ffe0b815807ccc1d56257a1b5a794e7c552c97280da45dbeec98"): (("random-string", 2),),
    # code 2
    ("d56262e33ab3f302a54f5c0cb8bdc82d1f9d80ffbcc9b90d1e4f209b420ef029",
     "90390056cbb00ede3a636b545674634bfc6d425d3e8dfb1588e4f4bec3da2448"): (("random-string", 2),),
    # url/path 2
    ("e4a8bc83717b4f8ceae3ff5f5d3c67169ba0e25b773eb1b5bd2243779c0fefd4",
     "acbd958d4cf1658f68d2eb29e4b76e6d998313193c157cc7b946393cfec5d934"): (("random-string", 2),),
    # code 2, env-lookup 2
    ("ea014ccf1085280c36495f49336f280e5c9d918102550ab06f02ef70069248fa",
     "06864fb7f4e613ccd20ce008eb534d09f05a97645fbae4b6646fd4ad79d99dec"): (("secret-assignment", 4),),
}
