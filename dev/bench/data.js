window.BENCHMARK_DATA = {
  "lastUpdate": 1796969055627,
  "repoUrl": "https://github.com/ashim-kr-saha/shamir_share",
  "entries": {
    "Benchmark": [
      {
        "commit": {
          "author": {
            "email": "32305652+ashim-kr-saha@users.noreply.github.com",
            "name": "Ashim",
            "username": "ashim-kr-saha"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "bfa224d89b82491ef78c1a6253cf30b3aef42fd0",
          "message": "Merge pull request #4 from ashim-kr-saha/copilot/fix-update-benchmark-history\n\nFix benchmark history publishing",
          "timestamp": "2026-11-21T03:28:22+05:30",
          "tree_id": "b110c0428e50128e6c845dc41cf60a581fb30a25",
          "url": "https://github.com/ashim-kr-saha/shamir_share/commit/bfa224d89b82491ef78c1a6253cf30b3aef42fd0"
        },
        "date": 1795212798070,
        "tool": "cargo",
        "benches": [
          {
            "name": "split 1024 bytes",
            "value": 4390459,
            "range": "± 19753",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct secret",
            "value": 7106,
            "range": "± 219",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/1024_bytes",
            "value": 353086,
            "range": "± 6630",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/10240_bytes",
            "value": 3336839,
            "range": "± 25308",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/102400_bytes",
            "value": 33197754,
            "range": "± 620164",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/1024_bytes",
            "value": 3933420,
            "range": "± 75399",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/10240_bytes",
            "value": 37137655,
            "range": "± 181966",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/102400_bytes",
            "value": 370540960,
            "range": "± 2319993",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Large Secrets/complex_hierarchy_100KB",
            "value": 230281895,
            "range": "± 2432752",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/1024_bytes",
            "value": 38247,
            "range": "± 570",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/10240_bytes",
            "value": 348147,
            "range": "± 4605",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/102400_bytes",
            "value": 3454965,
            "range": "± 52075",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/1024_bytes",
            "value": 75571,
            "range": "± 2535",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/10240_bytes",
            "value": 686094,
            "range": "± 1895",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/102400_bytes",
            "value": 6796790,
            "range": "± 127913",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/president_alone",
            "value": 38245,
            "range": "± 110",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/vp_executive_collaboration",
            "value": 38345,
            "range": "± 689",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/all_levels_together",
            "value": 244126,
            "range": "± 1892",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS vs Shamir Comparison/regular_shamir_1KB",
            "value": 119266,
            "range": "± 2343",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS vs Shamir Comparison/hsss_workflow_1KB",
            "value": 119928,
            "range": "± 1143",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Scheme Creation/simple_scheme_creation",
            "value": 142,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Scheme Creation/complex_scheme_creation",
            "value": 543,
            "range": "± 2",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_1024_bytes",
            "value": 90540,
            "range": "± 1235",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_10240_bytes",
            "value": 851387,
            "range": "± 2140",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_102400_bytes",
            "value": 8477217,
            "range": "± 32539",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_1048576_bytes",
            "value": 91017037,
            "range": "± 603037",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_1024_bytes",
            "value": 23344,
            "range": "± 141",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_10240_bytes",
            "value": 213285,
            "range": "± 401",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_102400_bytes",
            "value": 2119308,
            "range": "± 8986",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_1048576_bytes",
            "value": 21728433,
            "range": "± 415195",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_1024_bytes",
            "value": 114386,
            "range": "± 1916",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_10240_bytes",
            "value": 1068795,
            "range": "± 8589",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_102400_bytes",
            "value": 10612332,
            "range": "± 293647",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_1048576_bytes",
            "value": 112920823,
            "range": "± 428352",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/10_shares",
            "value": 960676,
            "range": "± 3219",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/50_shares",
            "value": 22406941,
            "range": "± 609558",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/100_shares",
            "value": 88382257,
            "range": "± 417723",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/200_shares",
            "value": 352719768,
            "range": "± 1837215",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/256_bytes",
            "value": 7122330,
            "range": "± 189601",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/1024_bytes",
            "value": 22417706,
            "range": "± 81839",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/4096_bytes",
            "value": 83384255,
            "range": "± 1714083",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/16384_bytes",
            "value": 327490894,
            "range": "± 3547916",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_vs_split/split_100_shares",
            "value": 88465709,
            "range": "± 1774784",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_vs_split/refresh_100_shares",
            "value": 88487144,
            "range": "± 288654",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/1024_bytes",
            "value": 1242548,
            "range": "± 22259",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/10240_bytes",
            "value": 1934432,
            "range": "± 47136",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/102400_bytes",
            "value": 9786502,
            "range": "± 244443",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/1048576_bytes",
            "value": 93725080,
            "range": "± 2288489",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/1024_bytes",
            "value": 94895,
            "range": "± 353",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/10240_bytes",
            "value": 306465,
            "range": "± 2049",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/102400_bytes",
            "value": 2425117,
            "range": "± 23887",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/1048576_bytes",
            "value": 24964303,
            "range": "± 92140",
            "unit": "ns/iter"
          },
          {
            "name": "Streaming vs In-Memory Comparison/in_memory_workflow_100KB",
            "value": 10973902,
            "range": "± 69077",
            "unit": "ns/iter"
          },
          {
            "name": "Streaming vs In-Memory Comparison/streaming_workflow_100KB",
            "value": 11038316,
            "range": "± 49208",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/1024_bytes",
            "value": 11172863,
            "range": "± 233331",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/4096_bytes",
            "value": 8814252,
            "range": "± 95439",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/16384_bytes",
            "value": 8248873,
            "range": "± 71820",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/65536_bytes",
            "value": 8132154,
            "range": "± 35608",
            "unit": "ns/iter"
          },
          {
            "name": "streaming_integrity_check/with_integrity_check",
            "value": 11026628,
            "range": "± 308431",
            "unit": "ns/iter"
          },
          {
            "name": "streaming_integrity_check/without_integrity_check",
            "value": 10878520,
            "range": "± 84208",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "ashimsaha2311@gmail.com",
            "name": "Ashim",
            "username": "ashim-kr-saha"
          },
          "committer": {
            "email": "ashimsaha2311@gmail.com",
            "name": "Ashim",
            "username": "ashim-kr-saha"
          },
          "distinct": true,
          "id": "eb84b46f19c12dbe378396d8fe032efa9b143fd4",
          "message": "feat: add context7.json configuration file",
          "timestamp": "2026-11-21T04:25:50+05:30",
          "tree_id": "6d0799945fc091a240c0f52a8ad35b810afd8d4d",
          "url": "https://github.com/ashim-kr-saha/shamir_share/commit/eb84b46f19c12dbe378396d8fe032efa9b143fd4"
        },
        "date": 1795216331867,
        "tool": "cargo",
        "benches": [
          {
            "name": "split 1024 bytes",
            "value": 7133113,
            "range": "± 30040",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct secret",
            "value": 10019,
            "range": "± 16",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/1024_bytes",
            "value": 576375,
            "range": "± 11249",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/10240_bytes",
            "value": 5443954,
            "range": "± 39267",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/102400_bytes",
            "value": 54123956,
            "range": "± 772855",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/1024_bytes",
            "value": 6576838,
            "range": "± 10725",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/10240_bytes",
            "value": 62231052,
            "range": "± 68344",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/102400_bytes",
            "value": 621728195,
            "range": "± 876492",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Large Secrets/complex_hierarchy_100KB",
            "value": 385990270,
            "range": "± 1498888",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/1024_bytes",
            "value": 54823,
            "range": "± 97",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/10240_bytes",
            "value": 498901,
            "range": "± 477",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/102400_bytes",
            "value": 4932555,
            "range": "± 11734",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/1024_bytes",
            "value": 110247,
            "range": "± 1681",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/10240_bytes",
            "value": 989378,
            "range": "± 4262",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/102400_bytes",
            "value": 9781917,
            "range": "± 32160",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/president_alone",
            "value": 54900,
            "range": "± 121",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/vp_executive_collaboration",
            "value": 54827,
            "range": "± 157",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/all_levels_together",
            "value": 353680,
            "range": "± 4098",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS vs Shamir Comparison/regular_shamir_1KB",
            "value": 176736,
            "range": "± 686",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS vs Shamir Comparison/hsss_workflow_1KB",
            "value": 177838,
            "range": "± 318",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Scheme Creation/simple_scheme_creation",
            "value": 128,
            "range": "± 0",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Scheme Creation/complex_scheme_creation",
            "value": 449,
            "range": "± 8",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_1024_bytes",
            "value": 143478,
            "range": "± 1908",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_10240_bytes",
            "value": 1354170,
            "range": "± 2162",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_102400_bytes",
            "value": 13461124,
            "range": "± 18286",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_1048576_bytes",
            "value": 141603278,
            "range": "± 326678",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_1024_bytes",
            "value": 33160,
            "range": "± 87",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_10240_bytes",
            "value": 302613,
            "range": "± 426",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_102400_bytes",
            "value": 2993814,
            "range": "± 17805",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_1048576_bytes",
            "value": 30625250,
            "range": "± 59664",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_1024_bytes",
            "value": 176787,
            "range": "± 515",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_10240_bytes",
            "value": 1657290,
            "range": "± 5305",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_102400_bytes",
            "value": 16462608,
            "range": "± 201055",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_1048576_bytes",
            "value": 172433131,
            "range": "± 265186",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/10_shares",
            "value": 1498752,
            "range": "± 3783",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/50_shares",
            "value": 36531034,
            "range": "± 21471",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/100_shares",
            "value": 145565674,
            "range": "± 495748",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/200_shares",
            "value": 581463130,
            "range": "± 976325",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/256_bytes",
            "value": 11121069,
            "range": "± 18845",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/1024_bytes",
            "value": 36529413,
            "range": "± 369126",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/4096_bytes",
            "value": 138194358,
            "range": "± 397873",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/16384_bytes",
            "value": 544696178,
            "range": "± 775863",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_vs_split/split_100_shares",
            "value": 145176123,
            "range": "± 795468",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_vs_split/refresh_100_shares",
            "value": 145569164,
            "range": "± 542504",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/1024_bytes",
            "value": 1269057,
            "range": "± 11032",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/10240_bytes",
            "value": 2477250,
            "range": "± 26372",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/102400_bytes",
            "value": 15528221,
            "range": "± 46982",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/1048576_bytes",
            "value": 151781197,
            "range": "± 475300",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/1024_bytes",
            "value": 83979,
            "range": "± 290",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/10240_bytes",
            "value": 379410,
            "range": "± 446",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/102400_bytes",
            "value": 3325346,
            "range": "± 4101",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/1048576_bytes",
            "value": 33729758,
            "range": "± 22460",
            "unit": "ns/iter"
          },
          {
            "name": "Streaming vs In-Memory Comparison/in_memory_workflow_100KB",
            "value": 16452346,
            "range": "± 15857",
            "unit": "ns/iter"
          },
          {
            "name": "Streaming vs In-Memory Comparison/streaming_workflow_100KB",
            "value": 17750789,
            "range": "± 57927",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/1024_bytes",
            "value": 16782484,
            "range": "± 126498",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/4096_bytes",
            "value": 14725086,
            "range": "± 30315",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/16384_bytes",
            "value": 14240113,
            "range": "± 32744",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/65536_bytes",
            "value": 14153315,
            "range": "± 32742",
            "unit": "ns/iter"
          },
          {
            "name": "streaming_integrity_check/with_integrity_check",
            "value": 17747961,
            "range": "± 60766",
            "unit": "ns/iter"
          },
          {
            "name": "streaming_integrity_check/without_integrity_check",
            "value": 17649960,
            "range": "± 51171",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "ashimsaha2311@gmail.com",
            "name": "Ashim",
            "username": "ashim-kr-saha"
          },
          "committer": {
            "email": "ashimsaha2311@gmail.com",
            "name": "Ashim",
            "username": "ashim-kr-saha"
          },
          "distinct": true,
          "id": "22020b71f669a8c5a23414b0b7bcdc5d8d982b08",
          "message": "feat(verification): add Aeneas + Lean 4 formal verification and CI gates\n\n- Extract pure core math into src/core_math.rs and verify GF(2^8), polynomial evaluation, Lagrange reconstruction, proactive refresh, wire format, and config validation in Lean 4 via Charon + Aeneas\n- Add transparent subtle models in External/, zero-sorry proofs in Proofs/, and 68 standard-axiom-only checks in AxiomCheck.lean\n- Document trusted computing base in verification/TRUSTED_BASE.md and add verify-extract, verify-lean, and verify recipes in justfile\n- Add .github/workflows/formal_verification.yml (aeneas-drift-check and lean-proofs) and update ci.yml with package exclusion and core_math Miri checks",
          "timestamp": "2026-12-11T10:56:23+05:30",
          "tree_id": "88326fe19ba337b318c1caacc9b8e53174aa080f",
          "url": "https://github.com/ashim-kr-saha/shamir_share/commit/22020b71f669a8c5a23414b0b7bcdc5d8d982b08"
        },
        "date": 1796967959944,
        "tool": "cargo",
        "benches": [
          {
            "name": "split 1024 bytes",
            "value": 9390387,
            "range": "± 59848",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct secret",
            "value": 12928,
            "range": "± 336",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/1024_bytes",
            "value": 740930,
            "range": "± 4320",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/10240_bytes",
            "value": 6998308,
            "range": "± 109590",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/102400_bytes",
            "value": 69542335,
            "range": "± 138935",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/1024_bytes",
            "value": 8377933,
            "range": "± 34596",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/10240_bytes",
            "value": 79270271,
            "range": "± 258489",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/102400_bytes",
            "value": 792376989,
            "range": "± 1344690",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Large Secrets/complex_hierarchy_100KB",
            "value": 491966389,
            "range": "± 1964389",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/1024_bytes",
            "value": 71404,
            "range": "± 114",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/10240_bytes",
            "value": 650793,
            "range": "± 987",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/102400_bytes",
            "value": 6449825,
            "range": "± 15826",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/1024_bytes",
            "value": 142339,
            "range": "± 1405",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/10240_bytes",
            "value": 1290985,
            "range": "± 7297",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/102400_bytes",
            "value": 12778873,
            "range": "± 35478",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/president_alone",
            "value": 71392,
            "range": "± 327",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/vp_executive_collaboration",
            "value": 71415,
            "range": "± 1029",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/all_levels_together",
            "value": 452677,
            "range": "± 1735",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS vs Shamir Comparison/regular_shamir_1KB",
            "value": 232203,
            "range": "± 1999",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS vs Shamir Comparison/hsss_workflow_1KB",
            "value": 233589,
            "range": "± 494",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Scheme Creation/simple_scheme_creation",
            "value": 165,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Scheme Creation/complex_scheme_creation",
            "value": 590,
            "range": "± 7",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_1024_bytes",
            "value": 188817,
            "range": "± 2217",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_10240_bytes",
            "value": 1781956,
            "range": "± 14211",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_102400_bytes",
            "value": 17713851,
            "range": "± 19378",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_1048576_bytes",
            "value": 186262916,
            "range": "± 800277",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_1024_bytes",
            "value": 43192,
            "range": "± 446",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_10240_bytes",
            "value": 394916,
            "range": "± 2185",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_102400_bytes",
            "value": 3914261,
            "range": "± 12012",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_1048576_bytes",
            "value": 40060120,
            "range": "± 36851",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_1024_bytes",
            "value": 232154,
            "range": "± 1833",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_10240_bytes",
            "value": 2176618,
            "range": "± 6986",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_102400_bytes",
            "value": 21636457,
            "range": "± 208080",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_1048576_bytes",
            "value": 226376964,
            "range": "± 205711",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/10_shares",
            "value": 1938813,
            "range": "± 6874",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/50_shares",
            "value": 46876601,
            "range": "± 421777",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/100_shares",
            "value": 186532733,
            "range": "± 259965",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/200_shares",
            "value": 744374195,
            "range": "± 1296032",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/256_bytes",
            "value": 14279152,
            "range": "± 253144",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/1024_bytes",
            "value": 46879696,
            "range": "± 46112",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/4096_bytes",
            "value": 177240931,
            "range": "± 521431",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/16384_bytes",
            "value": 698879076,
            "range": "± 2694335",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_vs_split/split_100_shares",
            "value": 184503581,
            "range": "± 205768",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_vs_split/refresh_100_shares",
            "value": 186525913,
            "range": "± 156223",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/1024_bytes",
            "value": 1517220,
            "range": "± 11090",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/10240_bytes",
            "value": 3017417,
            "range": "± 18873",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/102400_bytes",
            "value": 18864475,
            "range": "± 89414",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/1048576_bytes",
            "value": 187258754,
            "range": "± 726513",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/1024_bytes",
            "value": 108879,
            "range": "± 2371",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/10240_bytes",
            "value": 487116,
            "range": "± 7184",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/102400_bytes",
            "value": 4289102,
            "range": "± 22155",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/1048576_bytes",
            "value": 43640224,
            "range": "± 142160",
            "unit": "ns/iter"
          },
          {
            "name": "Streaming vs In-Memory Comparison/in_memory_workflow_100KB",
            "value": 21641483,
            "range": "± 182368",
            "unit": "ns/iter"
          },
          {
            "name": "Streaming vs In-Memory Comparison/streaming_workflow_100KB",
            "value": 21618643,
            "range": "± 106164",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/1024_bytes",
            "value": 20822596,
            "range": "± 20557",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/4096_bytes",
            "value": 18185727,
            "range": "± 61397",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/16384_bytes",
            "value": 17197866,
            "range": "± 82947",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/65536_bytes",
            "value": 16939364,
            "range": "± 113628",
            "unit": "ns/iter"
          },
          {
            "name": "streaming_integrity_check/with_integrity_check",
            "value": 21621222,
            "range": "± 125587",
            "unit": "ns/iter"
          },
          {
            "name": "streaming_integrity_check/without_integrity_check",
            "value": 21466866,
            "range": "± 87275",
            "unit": "ns/iter"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "ashimsaha2311@gmail.com",
            "name": "Ashim",
            "username": "ashim-kr-saha"
          },
          "committer": {
            "email": "ashimsaha2311@gmail.com",
            "name": "Ashim",
            "username": "ashim-kr-saha"
          },
          "distinct": true,
          "id": "dd0b37d3c6dfdcc5c69c3afdf8393c144fbf3430",
          "message": "chore: allow BSD-2-Clause license in cargo-deny configuration",
          "timestamp": "2026-12-11T11:15:06+05:30",
          "tree_id": "6127c3a18c9a489bc4379d478ee8ad61410eb035",
          "url": "https://github.com/ashim-kr-saha/shamir_share/commit/dd0b37d3c6dfdcc5c69c3afdf8393c144fbf3430"
        },
        "date": 1796969055134,
        "tool": "cargo",
        "benches": [
          {
            "name": "split 1024 bytes",
            "value": 8963189,
            "range": "± 93107",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct secret",
            "value": 12690,
            "range": "± 66",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/1024_bytes",
            "value": 690463,
            "range": "± 1557",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/10240_bytes",
            "value": 6523950,
            "range": "± 20015",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Simple/simple_scheme/102400_bytes",
            "value": 64910199,
            "range": "± 161277",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/1024_bytes",
            "value": 7498795,
            "range": "± 15723",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/10240_bytes",
            "value": 70984712,
            "range": "± 155903",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Complex/complex_scheme/102400_bytes",
            "value": 710935329,
            "range": "± 1449611",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Split Large Secrets/complex_hierarchy_100KB",
            "value": 441108170,
            "range": "± 942183",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/1024_bytes",
            "value": 73087,
            "range": "± 391",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/10240_bytes",
            "value": 667289,
            "range": "± 2087",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Simple/simple_scheme/102400_bytes",
            "value": 6608491,
            "range": "± 25809",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/1024_bytes",
            "value": 145714,
            "range": "± 565",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/10240_bytes",
            "value": 1324091,
            "range": "± 5500",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Complex/complex_scheme/102400_bytes",
            "value": 13100662,
            "range": "± 50900",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/president_alone",
            "value": 73054,
            "range": "± 1162",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/vp_executive_collaboration",
            "value": 73016,
            "range": "± 161",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Reconstruct Collaboration/all_levels_together",
            "value": 464898,
            "range": "± 1785",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS vs Shamir Comparison/regular_shamir_1KB",
            "value": 223628,
            "range": "± 799",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS vs Shamir Comparison/hsss_workflow_1KB",
            "value": 224124,
            "range": "± 3108",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Scheme Creation/simple_scheme_creation",
            "value": 161,
            "range": "± 1",
            "unit": "ns/iter"
          },
          {
            "name": "HSSS Scheme Creation/complex_scheme_creation",
            "value": 614,
            "range": "± 3",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_1024_bytes",
            "value": 183326,
            "range": "± 2350",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_10240_bytes",
            "value": 1729634,
            "range": "± 26032",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_102400_bytes",
            "value": 17208384,
            "range": "± 100786",
            "unit": "ns/iter"
          },
          {
            "name": "split/split_1048576_bytes",
            "value": 181112854,
            "range": "± 320365",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_1024_bytes",
            "value": 44155,
            "range": "± 142",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_10240_bytes",
            "value": 404172,
            "range": "± 726",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_102400_bytes",
            "value": 4004223,
            "range": "± 34178",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct/reconstruct_1048576_bytes",
            "value": 40996296,
            "range": "± 102104",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_1024_bytes",
            "value": 227489,
            "range": "± 855",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_10240_bytes",
            "value": 2134336,
            "range": "± 8768",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_102400_bytes",
            "value": 21216155,
            "range": "± 43650",
            "unit": "ns/iter"
          },
          {
            "name": "full_workflow/workflow_1048576_bytes",
            "value": 222101407,
            "range": "± 932063",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/10_shares",
            "value": 1769333,
            "range": "± 25874",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/50_shares",
            "value": 41835121,
            "range": "± 47575",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/100_shares",
            "value": 166350056,
            "range": "± 446078",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares/refresh_shares/200_shares",
            "value": 662356626,
            "range": "± 1309182",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/256_bytes",
            "value": 12752693,
            "range": "± 32178",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/1024_bytes",
            "value": 41816458,
            "range": "± 60821",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/4096_bytes",
            "value": 158124334,
            "range": "± 407004",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_shares_data_size/refresh_shares_data_size/16384_bytes",
            "value": 623321032,
            "range": "± 860180",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_vs_split/split_100_shares",
            "value": 161688491,
            "range": "± 161052",
            "unit": "ns/iter"
          },
          {
            "name": "refresh_vs_split/refresh_100_shares",
            "value": 166352344,
            "range": "± 433283",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/1024_bytes",
            "value": 1461001,
            "range": "± 16639",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/10240_bytes",
            "value": 3045864,
            "range": "± 48772",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/102400_bytes",
            "value": 19882696,
            "range": "± 465131",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream/split_stream/1048576_bytes",
            "value": 196442897,
            "range": "± 4227668",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/1024_bytes",
            "value": 106230,
            "range": "± 405",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/10240_bytes",
            "value": 527389,
            "range": "± 1419",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/102400_bytes",
            "value": 4740734,
            "range": "± 14976",
            "unit": "ns/iter"
          },
          {
            "name": "reconstruct_stream/reconstruct_stream/1048576_bytes",
            "value": 48146199,
            "range": "± 157852",
            "unit": "ns/iter"
          },
          {
            "name": "Streaming vs In-Memory Comparison/in_memory_workflow_100KB",
            "value": 21350436,
            "range": "± 1700583",
            "unit": "ns/iter"
          },
          {
            "name": "Streaming vs In-Memory Comparison/streaming_workflow_100KB",
            "value": 23266023,
            "range": "± 397244",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/1024_bytes",
            "value": 21178847,
            "range": "± 500788",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/4096_bytes",
            "value": 18859030,
            "range": "± 488692",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/16384_bytes",
            "value": 18349257,
            "range": "± 547522",
            "unit": "ns/iter"
          },
          {
            "name": "split_stream_chunk_sizes/chunk_size/65536_bytes",
            "value": 18063388,
            "range": "± 499536",
            "unit": "ns/iter"
          },
          {
            "name": "streaming_integrity_check/with_integrity_check",
            "value": 23188991,
            "range": "± 404183",
            "unit": "ns/iter"
          },
          {
            "name": "streaming_integrity_check/without_integrity_check",
            "value": 23163337,
            "range": "± 391253",
            "unit": "ns/iter"
          }
        ]
      }
    ]
  }
}