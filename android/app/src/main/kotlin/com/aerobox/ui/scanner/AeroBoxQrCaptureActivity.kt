package com.aerobox.ui.scanner

import android.content.Context
import com.aerobox.R
import com.aerobox.utils.AppLocaleManager
import com.journeyapps.barcodescanner.CaptureActivity
import com.journeyapps.barcodescanner.DecoratedBarcodeView

class AeroBoxQrCaptureActivity : CaptureActivity() {
    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLocaleManager.localizedContext(newBase))
    }

    override fun initializeContent(): DecoratedBarcodeView {
        setContentView(R.layout.aerobox_zxing_capture)
        return findViewById(R.id.zxing_barcode_scanner)
    }
}
