switch (h.h4[7] % 16) {
    case 0:
        hash_x16rs_func_0(&h, (H_blake));
        break;
    case 1:
        hash_x16rs_func_1(&h);
        break;
    case 2:
        hash_x16rs_func_2(&h, (T0), (T1), (T2), (T3));
        break;
    case 3:
        hash_x16rs_func_3(&h);
        break;
    case 4:
        hash_x16rs_func_4(&h);
        break;
    case 5:
        hash_x16rs_func_5(&h);
        break;
    case 6:
        hash_x16rs_func_6(&h);
        break;
    case 7:
        hash_x16rs_func_7(&h);
        break;
    case 8:
        hash_x16rs_func_8(&h, (AES0), (AES1), (AES2), (AES3));
        break;
    case 9:
        hash_x16rs_func_9(&h);
        break;
    case 10:
        hash_x16rs_func_10(&h, (AES0), (AES1), (AES2), (AES3));
        break;
    case 11:
        hash_x16rs_func_11(&h);
        break;
    case 12:
        hash_x16rs_func_12(&h, (mixtab0), (mixtab1), (mixtab2), (mixtab3));
        break;
    case 13:
        hash_x16rs_func_13(&h);
        break;
    case 14:
        hash_x16rs_func_14(&h, (LT0), (LT1), (LT2), (LT3), (LT4), (LT5), (LT6), (LT7));
        break;
    case 15:
        hash_x16rs_func_15(&h);
        break;
}
