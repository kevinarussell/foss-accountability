package org.fossaccountability.app

import android.app.Application
import org.fossaccountability.app.notifications.DigestSyncWorker
import org.fossaccountability.app.notifications.NotificationHelper

class FossAccountabilityApp : Application() {
    override fun onCreate() {
        super.onCreate()
        NotificationHelper.ensureChannels(this)
        DigestSyncWorker.schedulePeriodic(this)
    }
}
