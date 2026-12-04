# To do

- **Several rods in the water at once** (rod pods, bottom fishing): every fishing message carries
  the rod's id, but the app treats them all as one rod. Track each rod on its own, so reeling in
  one rod doesn't set the app to WAITING while another is still out, and a bite on one rod isn't
  missed while another rod's fish is still fighting.
- **BITE NOW too early after a fish leaves the bait**: the shield can still look broken from the
  fish that left, so the next bite fires BITE NOW at once. Check the shield again after a fish leaves.
