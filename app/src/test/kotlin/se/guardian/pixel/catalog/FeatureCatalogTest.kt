package se.guardian.pixel.catalog

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FeatureCatalogTest {

    @Test
    fun ownershipModelIsFreeForeverWithoutAdsTrackingOrDevOptions() {
        assertTrue(FeatureCatalog.policy.isFreeForever)
        assertFalse(FeatureCatalog.policy.adsPresent)
        assertFalse(FeatureCatalog.policy.subscriptionsEnabled)
        assertFalse(FeatureCatalog.policy.telemetryOrAdsPresent)
        assertFalse(FeatureCatalog.policy.developerOptionsRequiredInUse)
        assertTrue(FeatureCatalog.modules.isNotEmpty())

        for (module in FeatureCatalog.modules) {
            assertTrue("Expected unlockedForAllOwners for ${module.id}", module.unlockedForAllOwners)
            assertFalse("Expected no subscription for ${module.id}", module.subscriptionRequired)
            assertFalse("Expected no root requirement for ${module.id}", module.requiresRoot)
            assertFalse("Expected no dev-options requirement for ${module.id}", module.requiresDeveloperOptions)
        }
    }
}
