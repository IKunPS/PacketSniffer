#pragma once
#include <string>
#include <vector>
#include <unordered_map>

namespace sniffer
{
	class Language
	{
	public:
		static Language& instance();

		// Load language from JSON file (e.g. "zh_cn", "en_us")
		void SetLanguage(const std::string& langCode);

		// Translate a key — returns key itself if not found
		const char* Get(const char* key) const;
		const char* Get(const std::string& key) const;

		// Get all available language codes
		const std::vector<std::string>& GetAvailableLanguages() const;
		const std::string& GetCurrentLanguage() const;

	private:
		Language();
		void LoadLanguage(const std::string& langCode);

		std::unordered_map<std::string, std::string> m_Translations;
		std::vector<std::string> m_AvailableLanguages;
		std::string m_CurrentLanguage;
	};
}

// Convenience macro: returns translated const char* for the given key
#define _L(key) sniffer::Language::instance().Get(key)
