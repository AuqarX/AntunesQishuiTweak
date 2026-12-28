# 本机 macOS 构建（无 Mac 时走 GitHub Actions，见 .github/workflows/build.yml）
SDK := $(shell xcrun --sdk iphoneos --show-sdk-path)

AntunesQishuiTweak.dylib: src/AntunesQishuiTweak.m
	clang -dynamiclib -arch arm64 \
		-isysroot $(SDK) \
		-miphoneos-version-min=16.0 \
		-fobjc-arc -O2 -Wall \
		-install_name @executable_path/Frameworks/AntunesQishuiTweak.dylib \
		-framework Foundation -framework UIKit -framework MediaPlayer \
		-framework Security -framework QuartzCore \
		-o $@ $<

clean:
	rm -f AntunesQishuiTweak.dylib
