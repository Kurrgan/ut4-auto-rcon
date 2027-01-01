// Who gets rcon. Nothing here needs the engine, so tests/run_tests.py can build and check it on its own.
//
// Mod.ini on the server:
//   [AutoRcon]
//   AuthMode=Either                             Id, Key, Either (one is enough) or Both (same line). Missing: Either.
//   Admin=<name>,<account id>,<sha256 of key>   one line per admin; an empty field never matches
//   Admin=<name>,<account id>                   the short forms, for only one of the two
//   Admin=<name>,<sha256 of key>
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace Rules
{
	enum class EMode { None, Id, Key, Either, Both };
	enum class EMatch { No, Id, Key, Both };

	struct FDecision
	{
		EMatch Match = EMatch::No;
		EMode Mode = EMode::None;    // None: no section, or an AuthMode that is not one of the four
		int Admins = 0;              // usable Admin lines
		int BadLines = 0;            // Admin lines that were skipped; in Both mode also those without an ID or a key
		wchar_t Name[64] = {};       // of the admin that matched
	};

	inline wchar_t Lower(wchar_t C) { return C >= L'A' && C <= L'Z' ? wchar_t(C + 32) : C; }
	inline bool IsSpace(wchar_t C) { return C == L' ' || C == L'\t' || C == L'\r'; }
	inline bool IsHex(wchar_t C) { return (C >= L'0' && C <= L'9') || (Lower(C) >= L'a' && Lower(C) <= L'f'); }

	// A piece of text that is not zero-terminated.
	struct FSpan
	{
		const wchar_t* Data = L"";
		size_t Len = 0;

		FSpan() {}
		FSpan(const wchar_t* InData, size_t InLen) : Data(InData), Len(InLen) {}
		explicit FSpan(const wchar_t* Text) : Data(Text) { while (Text[Len]) { ++Len; } }

		FSpan Trim() const
		{
			FSpan Out = *this;
			while (Out.Len && IsSpace(Out.Data[0])) { ++Out.Data; --Out.Len; }
			while (Out.Len && IsSpace(Out.Data[Out.Len - 1])) { --Out.Len; }
			return Out;
		}
		bool Is(const FSpan& Other) const
		{
			if (Len != Other.Len) { return false; }
			for (size_t i = 0; i < Len; ++i) { if (Lower(Data[i]) != Lower(Other.Data[i])) { return false; } }
			return true;
		}
		bool Is(const wchar_t* Text) const { return Is(FSpan(Text)); }
		// Takes the text before the first Mark off the front. False if there is no Mark; then it takes everything.
		bool Split(wchar_t Mark, FSpan& Before)
		{
			for (size_t i = 0; i < Len; ++i)
			{
				if (Data[i] == Mark)
				{
					Before = FSpan(Data, i);
					Data += i + 1;
					Len -= i + 1;
					return true;
				}
			}
			Before = *this;
			Data += Len;
			Len = 0;
			return false;
		}
	};

	inline bool IsHash(const FSpan& Text)
	{
		for (size_t i = 0; i < Text.Len; ++i) { if (!IsHex(Text.Data[i])) { return false; } }
		return Text.Len == 64;
	}

	// SHA-256 (FIPS 180-4) of a short message, as 64 lowercase hex characters.
	inline void Sha256Hex(const uint8_t* Message, size_t Size, wchar_t (&Out)[65])
	{
		static const uint32_t K[64] = {
			0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
			0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
			0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
			0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
			0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
			0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
			0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
			0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
		uint32_t H[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
		const uint64_t Bits = uint64_t(Size) * 8;
		const size_t Total = (Size + 9 + 63) / 64 * 64;
		auto Byte = [&](size_t i) -> uint32_t
		{
			if (i < Size) { return Message[i]; }
			if (i == Size) { return 0x80; }
			return i >= Total - 8 ? uint32_t(Bits >> (8 * (Total - 1 - i))) & 0xff : 0;
		};
		auto Rotate = [](uint32_t X, int N) { return (X >> N) | (X << (32 - N)); };
		for (size_t Block = 0; Block < Total; Block += 64)
		{
			uint32_t W[64];
			for (size_t t = 0; t < 16; ++t)
			{
				const size_t i = Block + t * 4;
				W[t] = Byte(i) << 24 | Byte(i + 1) << 16 | Byte(i + 2) << 8 | Byte(i + 3);
			}
			for (size_t t = 16; t < 64; ++t)
			{
				const uint32_t S0 = Rotate(W[t - 15], 7) ^ Rotate(W[t - 15], 18) ^ (W[t - 15] >> 3);
				const uint32_t S1 = Rotate(W[t - 2], 17) ^ Rotate(W[t - 2], 19) ^ (W[t - 2] >> 10);
				W[t] = W[t - 16] + S0 + W[t - 7] + S1;
			}
			uint32_t V[8];
			for (int i = 0; i < 8; ++i) { V[i] = H[i]; }
			for (int t = 0; t < 64; ++t)
			{
				const uint32_t S1 = Rotate(V[4], 6) ^ Rotate(V[4], 11) ^ Rotate(V[4], 25);
				const uint32_t T1 = V[7] + S1 + ((V[4] & V[5]) ^ (~V[4] & V[6])) + K[t] + W[t];
				const uint32_t S0 = Rotate(V[0], 2) ^ Rotate(V[0], 13) ^ Rotate(V[0], 22);
				const uint32_t T2 = S0 + ((V[0] & V[1]) ^ (V[0] & V[2]) ^ (V[1] & V[2]));
				for (int i = 7; i > 0; --i) { V[i] = V[i - 1]; }
				V[4] += T1;
				V[0] = T1 + T2;
			}
			for (int i = 0; i < 8; ++i) { H[i] += V[i]; }
		}
		for (int i = 0; i < 64; ++i) { Out[i] = L"0123456789abcdef"[(H[i / 8] >> (28 - 4 * (i % 8))) & 15]; }
		Out[64] = 0;
	}

	// The value of ?AdminKey= in a join address. Empty if there is none.
	inline FSpan KeyFromUrl(FSpan Url)
	{
		FSpan Part, Name;
		Url.Split(L'?', Part);  // the map
		while (Url.Len)
		{
			Url.Split(L'?', Part);
			if (Part.Split(L'=', Name) && Name.Is(L"AdminKey")) { return Part; }
		}
		return FSpan();
	}

	// Hash of a key as an admin would make it with sha256sum. Keys are plain ASCII; anything else gives no hash.
	inline bool HashKey(const FSpan& Key, wchar_t (&Out)[65])
	{
		uint8_t Bytes[256];
		if (Key.Len == 0 || Key.Len > sizeof(Bytes)) { return false; }
		for (size_t i = 0; i < Key.Len; ++i)
		{
			if (Key.Data[i] <= 0x20 || Key.Data[i] >= 0x7f) { return false; }
			Bytes[i] = uint8_t(Key.Data[i]);
		}
		Sha256Hex(Bytes, Key.Len, Out);
		return true;
	}

	// Reads a text file's characters: UTF-16 with a byte order mark (as the game writes) or UTF-8.
	class FReader
	{
	public:
		FReader(const uint8_t* InData, size_t InSize) : Data(InData), Size(InSize)
		{
			if (Size >= 2 && Data[0] == 0xff && Data[1] == 0xfe) { Wide = 1; Pos = 2; }
			else if (Size >= 2 && Data[0] == 0xfe && Data[1] == 0xff) { Wide = 2; Pos = 2; }
			else if (Size >= 3 && Data[0] == 0xef && Data[1] == 0xbb && Data[2] == 0xbf) { Pos = 3; }
		}
		// The next line without its end. A line longer than the buffer comes back empty. False at the end of the file.
		template <size_t N> bool Line(wchar_t (&Buffer)[N], FSpan& Out)
		{
			size_t Len = 0;
			bool bAny = false;
			wchar_t C;
			while (Next(C))
			{
				bAny = true;
				if (C == L'\n') { break; }
				if (Len < N) { Buffer[Len] = C; }
				++Len;
			}
			Out = FSpan(Buffer, Len <= N ? Len : 0);
			return bAny;
		}

	private:
		bool Next(wchar_t& C)
		{
			if (Wide)
			{
				if (Pos + 2 > Size) { return false; }
				C = wchar_t(Wide == 1 ? Data[Pos] | Data[Pos + 1] << 8 : Data[Pos] << 8 | Data[Pos + 1]);
				Pos += 2;
				return true;
			}
			if (Pos >= Size) { return false; }
			const uint8_t B = Data[Pos++];
			C = B < 0x80 ? wchar_t(B) : L'?';  // only a name can hold other characters, and it is only logged
			while (B >= 0x80 && Pos < Size && (Data[Pos] & 0xc0) == 0x80) { ++Pos; }
			return true;
		}
		const uint8_t* Data;
		size_t Size;
		size_t Pos = 0;
		int Wide = 0;
	};

	// Reads Mod.ini and decides for one player. LoginId is empty when the player has no account.
	inline FDecision Decide(const uint8_t* File, size_t Size, const FSpan& LoginId, const FSpan& Key)
	{
		FDecision Out;
		wchar_t Hash[65];
		const bool bHasKey = HashKey(Key, Hash);
		wchar_t IdName[64] = {}, KeyName[64] = {}, BothName[64] = {};
		bool bInSection = false, bSection = false, bId = false, bKey = false, bBoth = false;
		int HalfLines = 0;
		Out.Mode = EMode::Either;

		wchar_t Buffer[1024];
		FReader Reader(File, Size);
		for (FSpan Line; Reader.Line(Buffer, Line);)
		{
			Line = Line.Trim();
			if (Line.Len == 0 || Line.Data[0] == L';') { continue; }
			if (Line.Data[0] == L'[')
			{
				bInSection = Line.Is(L"[AutoRcon]");
				bSection |= bInSection;
				continue;
			}
			FSpan Name;
			if (!bInSection || !Line.Split(L'=', Name)) { continue; }
			Name = Name.Trim();
			if (Name.Len && Name.Data[0] == L'+') { Name = FSpan(Name.Data + 1, Name.Len - 1); }
			FSpan Value = Line.Trim();
			if (Value.Len >= 2 && Value.Data[0] == L'"' && Value.Data[Value.Len - 1] == L'"')
			{
				Value = FSpan(Value.Data + 1, Value.Len - 2);
			}
			if (Name.Is(L"AuthMode"))
			{
				Value = Value.Trim();
				Out.Mode = Value.Is(L"Id") ? EMode::Id : Value.Is(L"Key") ? EMode::Key
					: Value.Is(L"Either") ? EMode::Either : Value.Is(L"Both") ? EMode::Both : EMode::None;
			}
			else if (Name.Is(L"Admin"))
			{
				FSpan Label, Id;
				Value.Split(L',', Label);
				Value.Split(L',', Id);
				Id = Id.Trim();
				FSpan KeyHash = Value.Trim();
				if (!KeyHash.Len && IsHash(Id))  // <name>,<hash>: far too long for an account ID (32 characters)
				{
					KeyHash = Id;
					Id = FSpan();
				}
				const bool bHashOk = IsHash(KeyHash);
				if ((KeyHash.Len && !bHashOk) || (!KeyHash.Len && !Id.Len))
				{
					++Out.BadLines;
					continue;
				}
				++Out.Admins;
				if (!KeyHash.Len || !Id.Len) { ++HalfLines; }
				Label = Label.Trim();
				auto Remember = [&](wchar_t (&To)[64])
				{
					size_t i = 0;
					for (; i < Label.Len && i < 63; ++i) { To[i] = Label.Data[i] < 0x20 ? L'?' : Label.Data[i]; }
					To[i] = 0;
				};
				const bool bIdHere = Id.Len && Id.Is(LoginId);
				const bool bKeyHere = bHasKey && KeyHash.Len && KeyHash.Is(Hash);
				if (!bId && bIdHere) { bId = true; Remember(IdName); }
				if (!bKey && bKeyHere) { bKey = true; Remember(KeyName); }
				if (!bBoth && bIdHere && bKeyHere) { bBoth = true; Remember(BothName); }
			}
		}
		if (!bSection) { Out.Mode = EMode::None; }
		if (Out.Mode == EMode::Both)
		{
			Out.Admins -= HalfLines;
			Out.BadLines += HalfLines;
		}
		// A key says more than an account ID, so it is the one reported when Either finds the two.
		const wchar_t* Matched = nullptr;
		if (Out.Mode == EMode::Both) { if (bBoth) { Out.Match = EMatch::Both; Matched = BothName; } }
		else if (bKey && (Out.Mode == EMode::Key || Out.Mode == EMode::Either)) { Out.Match = EMatch::Key; Matched = KeyName; }
		else if (bId && (Out.Mode == EMode::Id || Out.Mode == EMode::Either)) { Out.Match = EMatch::Id; Matched = IdName; }
		for (size_t i = 0; Matched && Matched[i]; ++i) { Out.Name[i] = Matched[i]; }
		return Out;
	}
}
