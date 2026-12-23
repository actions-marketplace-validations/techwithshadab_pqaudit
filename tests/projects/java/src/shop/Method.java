package shop;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

@Getter
@RequiredArgsConstructor
public enum Method {
    FAST("AES/GCM/NoPadding"),
    SLOW("AES/CBC/PKCS5Padding");

    private final String transform;
}
