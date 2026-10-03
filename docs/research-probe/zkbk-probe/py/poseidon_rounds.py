# Runs the Poseidon reference round-number calculator (hadeshash code/calc_round_numbers.py, saved in
# refs/) for the BLS12-381 scalar field, without executing its module-level table printing.
import sys, types, os
HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, "..", "refs", "calc_round_numbers.py")).read()
src = src.split("def print_latex_table_combinations")[0]           # function definitions only
crypto = types.ModuleType("Crypto"); util = types.ModuleType("Crypto.Util"); num = types.ModuleType("Crypto.Util.number")
crypto.Util = util; util.number = num
sys.modules.update({"Crypto": crypto, "Crypto.Util": util, "Crypto.Util.number": num})
ns = {}
exec(src, ns)
p = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
for t in (3, 4, 5):
    print(f"BLS12-381 Fr, alpha=5, M=128, t={t}: (R_F, R_P, sbox_cost, size_cost) with security margin =",
          ns["calc_final_numbers_fixed"](p, t, 5, 128, True))
