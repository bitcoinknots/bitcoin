Mempool policy
--------------

- The default for `minrelaytxfee` and `incrementalrelayfee` changes from
  1 sat/vB to 0.1 sat/vB (0.000001 BTC/kvB). Set both to `0.00001` to keep
  the previous values. Nodes using `corepolicy` already had the lower
  values and see no change. Spam filter defaults and the dust threshold
  (`dustrelayfee`) are unchanged. So is the wallet's `mintxfee`, which must
  be lowered before the wallet will create a transaction paying less than
  1 sat/vB.

Mining policy
-------------

- The default for `blockmintxfee` changes from 1 sat/vB to 0.1 sat/vB, the
  same as the relay floor, so that block templates include what the node
  relays. The coin-age priority area (`blockprioritysize`) uses the same
  floor. Set `blockmintxfee=0.00001` to keep the previous value. Nodes
  using `corepolicy` keep its lower value and see no change.
