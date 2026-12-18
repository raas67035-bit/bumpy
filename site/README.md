<!-- coderabbit-ai-generated:v1 -->

# Site archive

`source/` contains the files extracted from `ss.zip`. Its original directory structure is preserved so relative asset paths can be inspected.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0748f3297655316547bc32e981bb9b8b1030c22fa43a9c99a1970b4a613b6c13 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5890307c46dee472909fb637d5b278f9c63f9b458ccf9863fd31be7229629f0d -->

The application serves the extracted pages and assets unchanged. The capture contains recorded API responses and payment links belonging to the source site; its frontend expects different APIs from this backend. Existing security headers block its inline replay script. Discord login, dashboard actions and payment flows have not been integrated or verified against this capture.

The backend remains under `app/`; Railway and SQLite settings are retained.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->
