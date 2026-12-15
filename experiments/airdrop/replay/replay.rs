// SolanaOS programs in LiteSVM (Agave's runtime):
//   cargo run --release --manifest-path tests/Cargo.toml -- airdrop build/solanaos_airdrop.so
//   cargo run --release --manifest-path tests/Cargo.toml -- ptoken  build/solanaos_ptoken.so
//   cargo run --release --manifest-path tests/Cargo.toml -- curve   build/solanaos_curve.so
use {
    litesvm::LiteSVM,
    solana_account::Account,
    solana_address::Address,
    solana_instruction::{account_meta::AccountMeta, Instruction},
    solana_keypair::Keypair,
    solana_message::Message,
    solana_signer::Signer,
    solana_transaction::Transaction,
};

const SYSTEM: Address = solana_address::address!("11111111111111111111111111111111");

fn send(svm: &mut LiteSVM, payer: &Keypair, ix: Instruction, signers: &[&Keypair]) -> bool {
    let mut all: Vec<&Keypair> = vec![payer];
    all.extend_from_slice(signers);
    let msg = Message::new(&[ix], Some(&payer.pubkey()));
    let tx = Transaction::new(&all, msg, svm.latest_blockhash());
    let r = svm.send_transaction(tx);
    svm.expire_blockhash();
    if let Err(e) = &r { println!("       refused: {:?}", e.err); }
    r.is_ok()
}

fn meta(a: Address, signer: bool, writable: bool) -> AccountMeta { AccountMeta { pubkey: a, is_signer: signer, is_writable: writable } }
fn own(svm: &mut LiteSVM, a: Address, program: Address, lamports: u64, len: usize) {
    svm.set_account(a, Account { lamports, data: vec![0; len], owner: program, executable: false, rent_epoch: 0 }).unwrap();
}

fn main() {
 let mut svm=LiteSVM::new(); let program=solana_address::address!("2M7MNS3m1gvc5ESmZQivM2MML9vzkDL16hg54zv8owR9");
 let elf=std::env::args().nth(1).expect("path to exact Airdrop ELF");
 svm.add_program_from_file(program,elf).unwrap();
 let payer=Keypair::new(); let admin=Keypair::new(); let d=Keypair::new(); let t=Keypair::new(); let u=Keypair::new(); let w=Keypair::new(); let other=Keypair::new();
 svm.airdrop(&payer.pubkey(),10_000_000_000).unwrap();
 for k in [&u,&w] {svm.airdrop(&k.pubkey(),10_000_000).unwrap();}
 for k in [&d,&other] {own(&mut svm,k.pubkey(),program,10_000_000,64);}
 own(&mut svm,t.pubkey(),program,10_000_000,80);
 let ix=|data,accounts|Instruction{program_id:program,data,accounts};
 use std::io::Write;
 let mut input=std::process::Command::new("node").arg("root.mjs").args([&program,&d.pubkey(),&t.pubkey(),&u.pubkey(),&admin.pubkey()].map(|a|a.as_ref().iter().map(|b|format!("{b:02x}")).collect::<String>())).output().unwrap();
 assert!(input.status.success());
 let root=std::mem::take(&mut input.stdout); assert_eq!(root.len(),32);
 for k in [&d,&other] {
 let mut data=vec![0];data.extend(&root);
 assert!(send(&mut svm,&payer,ix(data,vec![meta(k.pubkey(),true,true),meta(admin.pubkey(),true,false),meta(SYSTEM,false,false)]),&[k,&admin]));
 }
 let mut add=vec![1];add.extend(u.pubkey().as_ref());add.extend(0u64.to_le_bytes());
 assert!(send(&mut svm,&payer,ix(add,vec![meta(d.pubkey(),false,false),meta(t.pubkey(),true,true),meta(admin.pubkey(),true,false)]),&[&t,&admin]));
 let snapshot=|s:&LiteSVM| [&d,&t,&u,&w,&other].map(|k|{let a=s.get_account(&k.pubkey()).unwrap(); (a.lamports,a.data)});
 let claim=|dist:Address,user:Address|ix(vec![2],vec![meta(dist,false,true),meta(t.pubkey(),false,true),meta(user,true,true)]);
 let before=snapshot(&svm);
 assert!(!send(&mut svm,&payer,claim(d.pubkey(),w.pubkey()),&[&w]));assert_eq!(snapshot(&svm),before);
 assert!(!send(&mut svm,&payer,claim(other.pubkey(),u.pubkey()),&[&u]));assert_eq!(snapshot(&svm),before);
 assert!(send(&mut svm,&payer,claim(d.pubkey(),u.pubkey()),&[&u]));
 let mut expected=before; expected[1].1[72..80].copy_from_slice(&1u64.to_le_bytes());assert_eq!(snapshot(&svm),expected);
 assert!(!send(&mut svm,&payer,claim(d.pubkey(),u.pubkey()),&[&u]));assert_eq!(snapshot(&svm),expected);
 std::fs::write("dist.bin",&expected[0].1).unwrap();std::fs::write("ticket.bin",&expected[1].1).unwrap();
 assert!(std::process::Command::new("node").arg("verify.mjs").status().unwrap().success());
 std::io::stdout().flush().unwrap();
 println!("PASS: zero-amount claim, exact state diff, three rollbacks, runtime bytes accepted by receipt checker");
}
