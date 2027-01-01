#include "r3g_capd.h"

#include <sys/socket.h>
#include <linux/filter.h>
#include <errno.h>

/*
 * Hand-crafted Radiotap-aware Classic BPF (SO_ATTACH_FILTER).
 *
 * Packet layout on ARPHRD_IEEE80211_RADIOTAP:
 *   byte 2..3 : it_len (LE16, Radiotap header length)
 *   byte X+0  : 802.11 Frame Control byte 0 (bits 3:2 = Type: 0=Mgmt, 1=Ctrl, 2=Data)
 *   byte X+1  : 802.11 Frame Control byte 1 (bit 6 = 0x40 Protected/Encrypted)
 *
 * Runs directly in kernel before tpacket_rcv() memcpy -> eliminates up to 99% DDR copies.
 */
int bpf_apply_mode(int sock_fd, cap_mode_t mode, bool include_ctrl) {
    if (sock_fd < 0) return -EBADF;

    /* Fast path: full capture with control frames -> detach BPF filter */
    if (mode == CAP_MODE_FULL && include_ctrl) {
        int dummy = 0;
        (void)setsockopt(sock_fd, SOL_SOCKET, SO_DETACH_FILTER, &dummy, sizeof(dummy));
        return 0;
    }

    /* Fast path: snap256 with control frames -> single constant snaplen instruction */
    if (mode == CAP_MODE_SNAP256 && include_ctrl) {
        struct sock_filter code[] = {
            BPF_STMT(BPF_RET | BPF_K, 256),
        };
        struct sock_fprog prog = { .len = 1, .filter = code };
        return setsockopt(sock_fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
    }

    uint32_t mgmt_ret = (mode == CAP_MODE_SNAP256) ? 256U : PCAP_SNAPLEN;
    uint32_t ctrl_ret = include_ctrl ? ((mode == CAP_MODE_SNAP256) ? 256U : PCAP_SNAPLEN) : 0U;
    uint32_t unenc_data_ret = (mode == CAP_MODE_SNAP256) ? 256U : PCAP_SNAPLEN;
    uint32_t enc_data_ret = 0U;

    switch (mode) {
    case CAP_MODE_DIAG:    enc_data_ret = 0U;           break; /* drop encrypted data in kernel */
    case CAP_MODE_HEADER:  enc_data_ret = 96U;          break; /* keep Radiotap + 802.11 MAC hdr */
    case CAP_MODE_SNAP256: enc_data_ret = 256U;         break;
    case CAP_MODE_FULL:    enc_data_ret = PCAP_SNAPLEN; break;
    }

    /*
     * Exact instruction offsets verified:
     *  0..6  : X = (pkt[3] << 8) | pkt[2]  (Radiotap it_len LE16)
     *  7     : if X < 8   -> goto 20 (DROP)
     *  8     : if X > 256 -> goto 20 (DROP)
     *  9     : A = pkt[X + 0] (802.11 fc0)
     * 10     : A &= 0x0c (Frame Type)
     * 11     : if A == 0x00 (Mgmt) -> goto 17 (RET mgmt_ret)
     * 12     : if A == 0x04 (Ctrl) -> goto 18 (RET ctrl_ret)
     * 13     : if A != 0x08 (Data) -> goto 20 (DROP)
     * 14     : A = pkt[X + 1] (802.11 fc1)
     * 15     : A &= 0x40 (Protected bit)
     * 16     : if A == 0 -> goto 19 (unencrypted Data), else goto 21 (encrypted Data)
     * 17     : RET mgmt_ret
     * 18     : RET ctrl_ret
     * 19     : RET unenc_data_ret
     * 20     : RET 0 (DROP)
     * 21     : RET enc_data_ret
     */
    struct sock_filter code[22] = {
        /* 0 */  BPF_STMT(BPF_LD  | BPF_B   | BPF_ABS, 3),
        /* 1 */  BPF_STMT(BPF_ALU | BPF_LSH | BPF_K,   8),
        /* 2 */  BPF_STMT(BPF_ST, 0),
        /* 3 */  BPF_STMT(BPF_LD  | BPF_B   | BPF_ABS, 2),
        /* 4 */  BPF_STMT(BPF_LDX | BPF_MEM, 0),
        /* 5 */  BPF_STMT(BPF_ALU | BPF_OR  | BPF_X,   0),
        /* 6 */  BPF_STMT(BPF_MISC | BPF_TAX, 0),
        /* 7 */  BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 8,   0, 12), /* false -> 7+1+12 = 20 */
        /* 8 */  BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 256, 11, 0), /* true  -> 8+1+11 = 20 */
        /* 9 */  BPF_STMT(BPF_LD  | BPF_B   | BPF_IND, 0),
        /* 10 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x0c),
        /* 11 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x00, 5, 0), /* true  -> 11+1+5 = 17 */
        /* 12 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x04, 5, 0), /* true  -> 12+1+5 = 18 */
        /* 13 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x08, 0, 6), /* false -> 13+1+6 = 20 */
        /* 14 */ BPF_STMT(BPF_LD  | BPF_B   | BPF_IND, 1),
        /* 15 */ BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0x40),
        /* 16 */ BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0x00, 2, 4), /* true->19, false->21 */
        /* 17 */ BPF_STMT(BPF_RET | BPF_K, mgmt_ret),
        /* 18 */ BPF_STMT(BPF_RET | BPF_K, ctrl_ret),
        /* 19 */ BPF_STMT(BPF_RET | BPF_K, unenc_data_ret),
        /* 20 */ BPF_STMT(BPF_RET | BPF_K, 0),
        /* 21 */ BPF_STMT(BPF_RET | BPF_K, enc_data_ret),
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(code) / sizeof(code[0])),
        .filter = code
    };
    return setsockopt(sock_fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog));
}
