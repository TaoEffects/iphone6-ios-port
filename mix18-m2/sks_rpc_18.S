.text
.p2align 2
// 22M84 (xnu-11417) modern SKS -> 12 v0. Wrappers portés de sks_rpc.S 16.6
// (20M73) : ABI callers préservée 7/8 (contrat M1 sks_contract_18.py).
// Darwin packs stack u32s; sN below is caller_sp+N.
// Les entrées modernes ne doivent être appelées qu'avec des entrées v0
// représentables ; les champs modern-only sont vérifiés (empty_blob) ou
// documentés comme droppés (backup : uuid x4/w5 + blob2 s0x18/s0x20, cf
// wrapper). Strings vides : pointeur non-null légal si longueur nulle.
.macro empty_blob pointer, length
    cbz \length, 1f
    cbz \pointer, rpc_bad_argument
    b rpc_unsupported
1:
.endm
.global media_create_v1
media_create_v1:
    // Sélecteur natif -1, policy 0 (caller 18 = même forme que 65e913c 16.6).
    cmn w3, #1
    b.ne rpc_unsupported
    cbnz w4, rpc_unsupported
    sub sp, sp, #0x20
    stp x29, x30, [sp, #0x10]
    add x29, sp, #0x10
    mov x3, x5
    mov x4, x6
    mov x5, x7
    ldp x6, x7, [sp, #0x20]
    ldp x8, x9, [sp, #0x30]
    stp x8, x9, [sp]
.global call_media_create_v1
call_media_create_v1:
    nop
    ldp x29, x30, [sp, #0x10]
    add sp, sp, #0x20
    ret

.global media_unwrap_v1
media_unwrap_v1:
    // w5=-1 sélecteur legacy natif ; w6 policy optionnelle refusée (16.6 idem).
    cmn w5, #1
    b.ne rpc_unsupported
    cbnz w6, rpc_unsupported
    sub sp, sp, #0x20
    stp x29, x30, [sp, #0x10]
    add x29, sp, #0x10
    mov x5, x7
    ldp x6, x7, [sp, #0x20]
    ldp x8, x9, [sp, #0x30]
    stp x8, x9, [sp]
.global call_media_unwrap_v1
call_media_unwrap_v1:
    nop
    ldp x29, x30, [sp, #0x10]
    add sp, sp, #0x20
    ret

.global file_op_v1
file_op_v1:
    empty_blob x4, w5                 // attributs volume/persona
    sub sp, sp, #0x40
    stp x29, x30, [sp, #0x30]
    add x29, sp, #0x30
    mov w4, w6
    mov x5, x7
    ldp w6, w7, [sp, #0x40]
    ldp x8, x9, [sp, #0x48]
    ldp x10, x11, [sp, #0x58]
    ldr x12, [sp, #0x68]
    stp x8, x9, [sp]
    stp x10, x11, [sp, #0x10]
    str x12, [sp, #0x20]
.global call_file_op_v1
call_file_op_v1:
    nop
    ldp x29, x30, [sp, #0x30]
    add sp, sp, #0x40
    ret

.global file_op_v2
file_op_v2:
    empty_blob x4, w5                 // attributs volume/persona
    ldr x8, [sp, #8]                  // blob1 s8 / u32 s16
    ldr w9, [sp, #16]
    empty_blob x8, w9
    ldr x8, [sp, #24]                 // blob2 s24 / u32 s32
    ldr w9, [sp, #32]
    empty_blob x8, w9
    sub sp, sp, #0x40
    stp x29, x30, [sp, #0x30]
    add x29, sp, #0x30
    mov w4, w6
    mov x5, x7
    ldr w6, [sp, #0x40]
    ldr w7, [sp, #0x64]
    ldp x8, x9, [sp, #0x68]
    ldp x10, x11, [sp, #0x78]
    ldr x12, [sp, #0x88] // caller s72, pas l'ancien s88 hors bornes
    stp x8, x9, [sp]
    stp x10, x11, [sp, #0x10]
    str x12, [sp, #0x20]
.global call_file_op_v2
call_file_op_v2:
    nop
    ldp x29, x30, [sp, #0x30]
    add sp, sp, #0x40
    ret

// SKS15 (file_wrap fusionné, requête v3) -> v0 file_wrap. Mapping argument
// hérité 16.6 (callers 20M73/19H422 ; 22M84 mêmes formes, contrat M1) :
// v2 x3/w4 = x5/w6, w5..s0 = w7,s0,s4,s8, blobs = s16/s24 + s32/s40,
// s40/s48/s52 = s48/s56/s60, ptr+flags s56/s64 = s80/s88, outputs = s96/s104/s112.
// Champs modern-only (blob x3/w4, ptr s64) refusés si non vides.
.global file_wrap_v3
file_wrap_v3:
    empty_blob x3, w4                 // blob 18-only
    empty_blob x5, w6                 // attributs volume/persona
    ldr x8, [sp, #16]
    ldr w9, [sp, #24]
    empty_blob x8, w9
    ldr x8, [sp, #32]
    ldr w9, [sp, #40]
    empty_blob x8, w9
    ldr x8, [sp, #64]                 // ptr 18-only (flags s72 suivent)
    cbnz x8, rpc_unsupported
    sub sp, sp, #0x40
    stp x29, x30, [sp, #0x30]
    add x29, sp, #0x30
    mov w3, w7
    ldr w4, [sp, #0x40]
    ldr w5, [sp, #0x44]
    ldr w6, [sp, #0x48]
    ldr x7, [sp, #0x70]
    ldr w8, [sp, #0x78]
    ldr w9, [sp, #0x7c]
    ldr x10, [sp, #0x90]
    ldr w11, [sp, #0x98]
    // rewrap : flags 13/14 (0x1c -> 0xc, 0 reste 0)
    and w11, w11, #0xffffffef
    ldp x12, x13, [sp, #0xa0]
    ldr x14, [sp, #0xb0]
    stp w8, w9, [sp]
    str x10, [sp, #8]
    str w11, [sp, #0x10]
    stp x12, x13, [sp, #0x18]
    str x14, [sp, #0x28]
.global call_file_wrap_v3
call_file_wrap_v3:
    nop
    ldp x29, x30, [sp, #0x30]
    add sp, sp, #0x40
    ret

// SKS16 : outputs 1,2,4 + result/length finaux préservés. Outputs 3/5 =
// paires byte-string v2 absentes de v0 : le décodeur natif d'une réponse
// TYPÉE VIDE préserve le pointeur buffer du caller et écrit longueur u32 0.
// Flags : 0x1c accepté exactement (bit 0x10 modern-only), envoyé 0xc.
.global file_unwrap_v2
file_unwrap_v2:
    empty_blob x4, w5                 // attributs volume/persona
    ldr x8, [sp, #16]                 // blob s16 / u32 s24
    ldr w9, [sp, #24]
    empty_blob x8, w9
    ldr w10, [sp, #8]
    cmp w10, #0x1c
    b.ne rpc_unsupported
    sub sp, sp, #0x50
    stp x29, x30, [sp, #0x40]
    add x29, sp, #0x40
    mov w4, w6
    mov x5, x7
    ldr x6, [sp, #0x50]
    mov w7, #0xc
    ldp x8, x9, [sp, #0x70]
    ldp x10, x11, [sp, #0x80]
    ldp x12, x13, [sp, #0xa0] // output4 = clé wrapped on-disk
    ldp x14, x15, [sp, #0xc0]
    stp x8, x9, [sp]
    stp x10, x11, [sp, #0x10]
    stp x12, x13, [sp, #0x20]
    stp x14, x15, [sp, #0x30]
.global call_file_unwrap_v2
call_file_unwrap_v2:
    nop
    cbnz w0, 3f
    ldr x8, [sp, #0x98]               // caller s72, output3 length pointer
    cbz x8, 2f
    str wzr, [x8]                    // 4 octets, pas 8 ; préserver *buffer
2:
    ldr x8, [sp, #0xb8]               // caller s104, output5 length pointer
    cbz x8, 3f
    str wzr, [x8]
3:
    ldp x29, x30, [sp, #0x40]
    add sp, sp, #0x50
    ret

// SKS61 : récepteur natif12 version0 uniquement. Cookie vide -> tail call v0
// (B, LR/SP intacts) ; cookie v1 non vide refusé, jamais effacé silencieusement.
.global sks61_v1
sks61_v1:
    cbnz x4, rpc_unsupported
    cbnz w5, rpc_unsupported
    mov x4, x6
    mov x5, x7
.global call_sks61_v1
call_sks61_v1:
    nop

// SKS31 backup rewrap — VARIANTE 18 (op wire moderne 32, v0 natif = 31).
// ABI v1 22M84 (dérivée du wrapper natif 0x6627ff0, caller_sp = x29+0x10) :
//   x0 client, x1, x2, w3 ; x4/w5 = uuid-blob (DROP, pas de champ v0) ;
//   w6, x7 ; s0 = flags (0x1c), s8/s0x10 = blob (ptr, w-len),
//   s0x18/s0x20 = blob2 (ptr, w-len) (DROP), s0x28 = ptr-vers-ptr clé out,
//   s0x30 = ptr-vers-u32 longueur out.
// ABI v0 (corps natif 0x6627eec, vérifié) : x0..w3 ; w4, x5 ; w6 = flags ;
//   x7 = blob ptr, s0 = blob len (w) ; s8 = ptr-vers-ptr clé out,
//   s0x10 = ptr-vers-u32 longueur out (le corps écrit *s8/*s0x10 lui-même,
//   fragment 0x661b0b0 = miroir exact du reply-handler v1 0x66280dc).
// Mapping : w4<-w6, x5<-x7, w6<-(s0&~0x10), x7<-s8, s0'<-s0x10,
//   s8'<-s0x28, s0x10'<-s0x30. Frame 0x30 => caller_sp = sp+0x30.
.global backup_rewrap_v1
backup_rewrap_v1:
    sub sp, sp, #0x30
    stp x29, x30, [sp, #0x20]
    add x29, sp, #0x20
    mov w4, w6                       // v0 w4 <- v1 w6
    mov x5, x7                       // v0 x5 <- v1 x7
    ldr w6, [sp, #0x30]              // v0 w6 <- v1 s0 (flags)
    and w6, w6, #0xffffffef          // bit 0x10 modern-only -> 0
    ldr x7, [sp, #0x38]              // v0 x7 <- v1 s8 (blob ptr)
    ldr w8, [sp, #0x40]              // v0 s0 <- v1 s0x10 (blob len)
    ldr x9, [sp, #0x58]              // v0 s8 <- v1 s0x28 (out clé)
    ldr x10, [sp, #0x60]             // v0 s0x10 <- v1 s0x30 (out longueur)
    str w8, [sp]
    stp x9, x10, [sp, #8]
.global call_backup_rewrap_v1
call_backup_rewrap_v1:
    nop
    ldp x29, x30, [sp, #0x20]
    add sp, sp, #0x30
    ret

// Erreurs IOReturn, jamais un succès forgé. Rejet feuille : LR/SP et tous les
// callee-saved préservés, sans lire aucun blob ou buffer de sortie.
rpc_bad_argument:
    mov w0, #0x2c2
    movk w0, #0xe000, lsl #16
    ret
rpc_unsupported:
    mov w0, #0x2c7
    movk w0, #0xe000, lsl #16
    ret

// _req_init local — réimplantation du helper donor 19H422 0x660e430 (16-ABI :
// w0 = id d'opération, struct requête dans x8 ; le corps v0 l'appelle par bl).
// Port du donor : zero 0x50 octets (movi + stp q0 ×2 + str q0), [x8+0x10]=w0,
// [x8+0x14]=résultat du getter registre. Le getter 18 = 0x660c0f0, byte-identique
// au donor 0x65f7be0 (prologue, str xzr, paire bl, ldr/lsr #3, chaîne
// movz 0xf7cf/movk 0xe353/0x9ba5 — vérifié M2).
// DELTA documenté : le chemin uuid ids 1/2 du donor (cmp w20,#1/#2 puis
// bl 0x660e4b8/0x660e530) n'est PAS porté — les champs restent zéro. Les 4
// corps transplantés appellent req_init avec les ops 9/15/16/61 uniquement ;
// le chemin 1/2 est mort pour eux (risq moindre, cf RAPPORT-M2 §risques).
.p2align 2
.global req_init_local
req_init_local:
    stp x20, x19, [sp, #-0x20]!
    stp x29, x30, [sp, #0x10]
    add x29, sp, #0x10
    mov x20, x0
    mov x19, x8
    movi v0.16b, #0
    stp q0, q0, [x8, #0x30]
    stp q0, q0, [x8, #0x10]
    str q0, [x8]
    str w0, [x8, #0x10]
.global call_req_getter
call_req_getter:
    nop
    stur x0, [x19, #0x14]
    ldp x29, x30, [sp, #0x10]
    ldp x20, x19, [sp], #0x20
    ret
