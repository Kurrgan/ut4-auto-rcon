#include "Rules.h"
#include <cstdio>
#include <string>
#include <vector>
using namespace Rules;

static int Failed = 0, Passed = 0;
#define CHECK(X) ((X) ? (void)++Passed : (void)(++Failed, printf("FAILED line %d: %s\n", __LINE__, #X)))

static std::wstring Sha(const std::string& S)
{
	wchar_t Out[65];
	Sha256Hex(reinterpret_cast<const uint8_t*>(S.data()), S.size(), Out);
	return Out;
}
static FDecision Run(const std::string& File, const wchar_t* Id, const wchar_t* Key)
{
	std::vector<uint8_t> Bytes(File.begin(), File.end());  // exact size, so the sanitizer sees any read past the end
	return Decide(Bytes.data(), Bytes.size(), FSpan(Id), FSpan(Key));
}
static std::string Utf16(const std::string& S, bool bBig)
{
	std::string Out = bBig ? "\xfe\xff" : "\xff\xfe";
	for (char C : S) { if (bBig) { Out += '\0'; Out += C; } else { Out += C; Out += '\0'; } }
	return Out;
}
static std::wstring Key(const wchar_t* Url) { const FSpan S = KeyFromUrl(FSpan(Url)); return std::wstring(S.Data, S.Len); }

int main(int Argc, char** Argv)
{
	if (Argc > 1)  // print a hash, for the comparison with Python in run_tests.py
	{
		printf("%ls\n", Sha(Argv[1]).c_str());
		return 0;
	}
	CHECK(Sha("") == L"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	CHECK(Sha("abc") == L"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	CHECK(Sha("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") == L"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

	const std::string H1 = "2c70e12b7a0646f92279f427c7b38e7334d8e5389cff167a1dc30e73f826b683";  // of "key"
	CHECK(Sha("key") == std::wstring(H1.begin(), H1.end()));
	const wchar_t* Ann = L"0123456789abcdef0123456789abcdef";
	const std::string AnnId = "0123456789ABCDEF0123456789abcdef";
	const std::string Lines = "Admin=Ann," + AnnId + ",\nAdmin=Bob,," + H1 + "\n";
	const std::string Head = "[AutoRcon]\n";

	// either one is enough, and that is the default
	for (const char* Mode : { "", "AuthMode=Either\n", "AuthMode=either\r\n", "AuthMode = \"Either\"\n" })
	{
		const std::string F = Head + Mode + Lines;
		CHECK(Run(F, Ann, L"").Match == EMatch::Id && std::wstring(Run(F, Ann, L"").Name) == L"Ann");
		CHECK(Run(F, L"", L"key").Match == EMatch::Key && std::wstring(Run(F, L"", L"key").Name) == L"Bob");
		CHECK(Run(F, Ann, L"key").Match == EMatch::Key);
		CHECK(Run(F, L"someone", L"wrong").Match == EMatch::No);
		CHECK(Run(F, L"", L"").Match == EMatch::No);
	}
	CHECK(Run(Head + "AuthMode=Id\n" + Lines, Ann, L"").Match == EMatch::Id);
	CHECK(Run(Head + "AuthMode=Id\n" + Lines, L"", L"key").Match == EMatch::No);
	CHECK(Run(Head + "AuthMode=Key\n" + Lines, L"", L"key").Match == EMatch::Key);
	CHECK(Run(Head + "AuthMode=Key\n" + Lines, Ann, L"").Match == EMatch::No);
	CHECK(Run(Head + Lines + "AuthMode=Id\n", L"", L"key").Match == EMatch::No);  // the order does not matter

	// Both: the ID and the key of the same line, wherever the mode is written
	const std::string Full = "Admin=Ann," + AnnId + "," + H1 + "\n";
	for (const std::string& F : { Head + "AuthMode=Both\n" + Full, Head + Full + "AuthMode=both\n", Head + "AuthMode=Both\n" + Lines + Full })
	{
		CHECK(Run(F, Ann, L"key").Match == EMatch::Both && std::wstring(Run(F, Ann, L"key").Name) == L"Ann");
		CHECK(Run(F, Ann, L"").Match == EMatch::No && Run(F, Ann, L"wrong").Match == EMatch::No);
		CHECK(Run(F, L"", L"key").Match == EMatch::No && Run(F, L"someone", L"key").Match == EMatch::No);
	}
	const FDecision Halves = Run(Head + "AuthMode=Both\n" + Lines + "Admin=Cy," + H1 + "\n", Ann, L"key");  // ID and key from different lines
	CHECK(Halves.Match == EMatch::No && Halves.Mode == EMode::Both && Halves.BadLines == 3 && Halves.Admins == 0);
	CHECK(Halves.Name[0] == 0);
	CHECK(Run(Head + Lines, L"", L"").BadLines == 0 && Run(Head + Lines, L"", L"").Admins == 2);
	for (const char* Mode : { "", "AuthMode=Id\n", "AuthMode=Key\n", "AuthMode=Either\n" }) { CHECK(Run(Head + Mode + Full, Ann, L"key").Match == (std::string(Mode) == "AuthMode=Id\n" ? EMatch::Id : EMatch::Key)); }

	// nothing is granted by a wrong or empty setting
	for (const char* Mode : { "AuthMode=\n", "AuthMode=Boht\n", "AuthMode=1\n", "AuthMode=Key;\n" })
	{
		CHECK(Run(Head + Mode + Lines, Ann, L"key").Match == EMatch::No);
		CHECK(Run(Head + Mode + Lines, Ann, L"key").Mode == EMode::None);
	}
	CHECK(Run("", Ann, L"key").Mode == EMode::None && Run("", Ann, L"key").Match == EMatch::No);
	CHECK(Run("[Other]\n" + Lines, Ann, L"key").Match == EMatch::No);
	CHECK(Run(Head + "[Other]\n" + Lines, Ann, L"key").Match == EMatch::No);
	CHECK(Run("[AutoRcon2]\n" + Lines, Ann, L"key").Match == EMatch::No);
	CHECK(Run(Lines + Head, Ann, L"key").Match == EMatch::No);
	CHECK(Run(Head + ";" + Lines, Ann, L"").Match == EMatch::No);

	// malformed admin lines are skipped and counted
	const FDecision Bad = Run(Head + "Admin=\nAdmin=Zed\nAdmin=Zed,,\nAdmin=Zed,,key\nAdmin=Zed," + AnnId + ",abc\nAdmin=Zed,," + H1 + "0\n", Ann, L"key");
	CHECK(Bad.Match == EMatch::No && Bad.BadLines == 6 && Bad.Admins == 0);
	CHECK(Run(Head + "Admin=Zed,,,\n", L"", L"").Match == EMatch::No);
	CHECK(Run(Head + "Admin=Ann," + AnnId, Ann, L"").Match == EMatch::Id);  // no third field, no line end
	CHECK(Run(Head + "Admin=" + std::string(3000, 'a') + "," + AnnId + ",\n" + Lines, L"", L"key").Match == EMatch::Key);
	CHECK(std::wstring(Run(Head + "Admin=" + std::string(200, 'a') + "," + AnnId + ",\n", Ann, L"").Name) == std::wstring(63, L'a'));
	CHECK(Run(Head + "Admin = Ann , " + AnnId + " , \r\n", Ann, L"").Match == EMatch::Id);
	CHECK(Run(Head + "Admin=\"Bob,," + H1 + "\"\n", L"", L"key").Match == EMatch::Key);
	CHECK(Run(Head + "+Admin=Bob,," + H1 + "\n", L"", L"key").Match == EMatch::Key);

	// the name may be empty, but its comma must stay
	CHECK(Run(Head + "Admin=," + AnnId + "\n", Ann, L"").Match == EMatch::Id);
	CHECK(Run(Head + "Admin=," + H1 + "\n", L"", L"key").Match == EMatch::Key);
	CHECK(Run(Head + "AuthMode=Both\nAdmin=," + AnnId + "," + H1 + "\n", Ann, L"key").Match == EMatch::Both);
	CHECK(Run(Head + "Admin=" + AnnId + "\n", Ann, L"").Match == EMatch::No);

	// short form: a hash in the second field is a key entry, never an account ID
	const std::string Short = "Admin=Bob," + H1;
	for (const char* End : { "", "\n", ",\r\n", " , \n" })
	{
		CHECK(Run(Head + Short + End, L"", L"key").Match == EMatch::Key);
		CHECK(std::wstring(Run(Head + Short + End, L"", L"key").Name) == L"Bob");
	}
	CHECK(Run(Head + Short, std::wstring(H1.begin(), H1.end()).c_str(), L"").Match == EMatch::No);
	CHECK(Run(Head + "AuthMode=Key\n" + Short, L"", L"key").Match == EMatch::Key);
	CHECK(Run(Head + "AuthMode=Id\n" + Short, L"", L"key").Match == EMatch::No);
	CHECK(Run(Head + Short, L"", L"wrong").Match == EMatch::No && Run(Head + Short, L"", L"wrong").Admins == 1);
	CHECK(Run(Head + Short + "," + H1, L"", L"key").Match == EMatch::Key);
	CHECK(Run(Head + "Admin=Bob,,," + H1, L"", L"key").Match == EMatch::No);

	// the hash itself, a prefix or another case of the key is not the key
	const std::wstring H1Wide(H1.begin(), H1.end());
	for (const wchar_t* K : { H1Wide.c_str(), L"ke", L"keyy", L"KEY", L"key ", L" key" }) { CHECK(Run(Head + Lines, L"", K).Match == EMatch::No); }
	CHECK(Run(Head + "Admin=Eve,,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n", L"", L"").Match == EMatch::No);  // hash of nothing
	CHECK(Run(Head + Lines, L"", std::wstring(5000, L'k').c_str()).Match == EMatch::No);

	// duplicates: the first line with a match names the admin; sections add up
	CHECK(std::wstring(Run(Head + "Admin=One," + AnnId + ",\nAdmin=Two," + AnnId + ",\n", Ann, L"").Name) == L"One");
	CHECK(Run(Head + "[X]\na=b\n" + Head + Lines, Ann, L"").Match == EMatch::Id);

	// encodings
	const std::string F = Head + "AuthMode=Either\r\n" + Lines;
	CHECK(Run(Utf16(F, false), Ann, L"").Match == EMatch::Id && Run(Utf16(F, false), L"", L"key").Match == EMatch::Key);
	CHECK(Run(Utf16(F, true), Ann, L"").Match == EMatch::Id);
	CHECK(Run("\xef\xbb\xbf" + F, Ann, L"").Match == EMatch::Id);
	CHECK(Run(Utf16(F, false) + "x", Ann, L"").Match == EMatch::Id);  // half a character at the end
	CHECK(std::wstring(Run(Head + "Admin=J\xc3\xb6rg," + AnnId + ",\n", Ann, L"").Name) == L"J?rg");

	// the join address
	CHECK(Key(L"/Game/Maps/UT-Entry?AdminKey=abc?Name=Player") == L"abc");
	CHECK(Key(L"/Game/Maps/UT-Entry?Name=x?adminkey=abc") == L"abc");
	CHECK(Key(L"/Game/Maps/UT-Entry?Name=AdminKey?Team=1") == L"");
	CHECK(Key(L"/Game/Maps/UT-Entry?MyAdminKey=abc") == L"" && Key(L"?AdminKey=") == L"" && Key(L"?AdminKey") == L"" && Key(L"") == L"");
	CHECK(Key(L"AdminKey=abc") == L"");
	CHECK(Key(L"/m?AdminKey=a=b") == L"a=b");

	printf("%d passed, %d failed\n", Passed, Failed);
	return Failed != 0;
}
