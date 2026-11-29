Mempool policy
--------------

- The default for `minrelaytxfee` and `incrementalrelayfee` changes from
  1 sat/vB to 0.1 sat/vB (0.000001 BTC/kvB). Set both to `0.00001` to keep
  the previous values. Nodes using `corepolicy` already had the lower
  values and see no change. Spam filter defaults, the dust threshold
  (`dustrelayfee`) and `blockmintxfee` are unchanged. So is the wallet's
  `mintxfee`, which must be lowered before the wallet will create a
  transaction paying less than 1 sat/vB.
